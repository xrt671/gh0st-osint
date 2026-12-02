import { useQueryClient } from "@tanstack/react-query";
import { Channel } from "@tauri-apps/api/core";
import { useCallback, useRef, useState } from "react";
import { commands } from "../bindings";
import { call, type EngineError } from "./engine";
import { keys } from "./queries";
import type {
  CertificateRequest,
  DomainRequest,
  EmailRequest,
  ExpansionOption,
  IpRequest,
  JobEvent,
  JobSummary,
  OrganizationRequest,
  RunStatus,
  Step,
  ThreatRequest,
} from "./types";

export type StepPhase =
  | "waiting"
  | "running"
  | "fallback"
  | "done"
  | "failed"
  | "skipped"
  | "cancelled";

export interface StepState {
  phase: StepPhase;
  source?: string;
  fallbackFrom?: string;
  code?: string;
  message?: string;
  observations?: number;
  newEntities?: number;
  warnings: string[];
  notes: string[];
}

/** Pasos de cada módulo, en el orden en que se muestran. */
export const DOMAIN_STEPS = [
  "dns",
  "registration",
  "certificate_transparency",
] as const satisfies readonly Step[];
export const IP_STEPS = [
  "registration",
  "asn",
  "reverse_dns",
  "geolocation",
] as const satisfies readonly Step[];
export const EMAIL_STEPS = [
  "email_address",
  "mail_dns",
  "dkim",
  "breaches",
] as const satisfies readonly Step[];
export const ORGANIZATION_STEPS = ["lei", "wikidata"] as const satisfies readonly Step[];
export const THREAT_STEPS = [
  "virustotal",
  "abusech",
  "abuseipdb",
  "otx",
  "greynoise",
  "internetdb",
  "tor_exit",
  "custom",
] as const satisfies readonly Step[];
export const CERTIFICATE_STEPS = [
  "certificate_transparency",
  "tls",
] as const satisfies readonly Step[];

const ALL_STEPS: Step[] = [
  "dns",
  "registration",
  "certificate_transparency",
  "asn",
  "reverse_dns",
  "geolocation",
  "tls",
  "email_address",
  "mail_dns",
  "dkim",
  "breaches",
  "file_metadata",
  "lei",
  "wikidata",
  ...THREAT_STEPS,
];

export interface JobState {
  running: boolean;
  jobId: string | null;
  target: string | null;
  steps: Record<Step, StepState>;
  status: RunStatus | null;
  error: EngineError | null;
}

function idleSteps(): Record<Step, StepState> {
  return Object.fromEntries(
    ALL_STEPS.map((step) => [step, { phase: "waiting", warnings: [], notes: [] }]),
  ) as unknown as Record<Step, StepState>;
}

const INITIAL: JobState = {
  running: false,
  jobId: null,
  target: null,
  steps: idleSteps(),
  status: null,
  error: null,
};

/** Aplica un evento de progreso del motor al estado de la tarea. */
export function reduceJobEvent(state: JobState, event: JobEvent): JobState {
  const patch = (step: Step, change: Partial<StepState>): JobState => ({
    ...state,
    steps: { ...state.steps, [step]: { ...state.steps[step], ...change } },
  });
  switch (event.type) {
    case "started":
      return { ...state, jobId: event.jobId, target: event.target };
    case "step_started":
      return patch(event.step, { phase: "running", source: event.source });
    case "step_fallback":
      return patch(event.step, {
        phase: "fallback",
        fallbackFrom: event.from,
        source: event.to,
        message: event.reason,
      });
    case "step_finished":
      return patch(event.step, {
        phase: "done",
        source: event.source,
        observations: event.stats.observations,
        newEntities: event.stats.newEntities,
        warnings: event.warnings,
        notes: event.notes,
      });
    case "step_failed":
      return patch(event.step, {
        phase: "failed",
        source: event.source,
        code: event.code,
        message: event.message,
      });
    case "step_skipped":
      return event.reason.kind === "opsec_blocked"
        ? patch(event.step, {
            phase: "skipped",
            code: "opsec_blocked",
            message: event.reason.profile,
          })
        : patch(event.step, { phase: "skipped", code: event.reason.kind });
    case "finished":
      return { ...state, status: event.status };
  }
}

/**
 * Ejecuta una tarea del motor y sigue su progreso por el canal de eventos. `run` lanza el
 * comando; `requested` dice qué pasos se pidieron (el resto se muestra como omitido).
 */
function useJob(investigationId: string, invalidateTarget: (target: string) => void) {
  const client = useQueryClient();
  const [state, setState] = useState<JobState>(INITIAL);
  const jobId = useRef<string | null>(null);

  const start = useCallback(
    async (
      requested: Partial<Record<Step, boolean>>,
      run: (channel: Channel<JobEvent>) => Promise<JobSummary>,
    ) => {
      const steps = idleSteps();
      for (const step of ALL_STEPS) {
        if (!requested[step]) steps[step].phase = "skipped";
      }
      setState({ ...INITIAL, running: true, steps });

      const channel = new Channel<JobEvent>();
      channel.onmessage = (event) => {
        if (event.type === "started") jobId.current = event.jobId;
        setState((current) => reduceJobEvent(current, event));
      };
      try {
        const summary = await run(channel);
        setState((current) => ({ ...current, running: false, status: summary.status }));
        invalidateTarget(summary.target);
        return summary.target;
      } catch (error) {
        setState((current) => ({ ...current, running: false, error: error as EngineError }));
        return null;
      } finally {
        jobId.current = null;
        // Una tarea puede añadir datos que se ven en otras secciones (grafo, IPs, dominios).
        void client.invalidateQueries({ queryKey: keys.investigation(investigationId) });
      }
    },
    [client, investigationId, invalidateTarget],
  );

  const cancel = useCallback(() => {
    if (jobId.current) void commands.cancelJob(jobId.current);
  }, []);

  const reset = useCallback(() => setState(INITIAL), []);

  return { state, start, cancel, reset };
}

/** Domain Intelligence. */
export function useDomainJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    (target: string) =>
      void client.invalidateQueries({ queryKey: keys.domainView(investigationId, target) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (domain: string, request: DomainRequest) =>
      job.start(
        {
          dns: request.dns,
          registration: request.registration,
          certificate_transparency: request.certificateTransparency,
        },
        (channel) => call(commands.runDomainLookup(investigationId, domain, request, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** IP Intelligence. */
export function useIpJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    (target: string) =>
      void client.invalidateQueries({ queryKey: keys.ipView(investigationId, target) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (ip: string, request: IpRequest) =>
      job.start(
        {
          registration: request.registration,
          asn: request.asn,
          reverse_dns: request.reverseDns,
          geolocation: request.geolocation,
        },
        (channel) => call(commands.runIpLookup(investigationId, ip, request, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** Certificate Intelligence. */
export function useCertificateJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    (target: string) =>
      void client.invalidateQueries({ queryKey: keys.certificateView(investigationId, target) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (domain: string, request: CertificateRequest) =>
      job.start(
        {
          certificate_transparency: request.certificateTransparency,
          tls: request.tls,
        },
        (channel) => call(commands.runCertificateLookup(investigationId, domain, request, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** Email Intelligence. `isEmail`: la entrada es una dirección (si no, un dominio). */
export function useEmailJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    (target: string) =>
      void client.invalidateQueries({ queryKey: keys.emailView(investigationId, target) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (target: string, request: EmailRequest) => {
      const isEmail = target.includes("@");
      return job.start(
        {
          email_address: isEmail,
          mail_dns: request.mailDns,
          dkim: request.dkim,
          breaches: isEmail && request.breaches,
        },
        (channel) => call(commands.runEmailLookup(investigationId, target, request, channel)),
      );
    },
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** Organization Intelligence. El resultado es la organización (por su LEI). */
export function useOrganizationJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    () => void client.invalidateQueries({ queryKey: keys.organizations(investigationId) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (lei: string, name: string, request: OrganizationRequest) =>
      job.start({ lei: request.gleif, wikidata: request.wikidata }, (channel) =>
        call(commands.runOrganizationLookup(investigationId, lei, name, request, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** Threat Intelligence. El resultado es el indicador consultado. */
export function useThreatJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    () => void client.invalidateQueries({ queryKey: keys.threatTargets(investigationId) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (indicator: string, request: ThreatRequest) =>
      job.start(
        {
          virustotal: request.virustotal,
          abusech: request.abusech,
          abuseipdb: request.abuseipdb,
          otx: request.otx,
          greynoise: request.greynoise,
          internetdb: request.internetdb,
          tor_exit: request.tor,
          custom: (request.custom?.length ?? 0) > 0,
        },
        (channel) => call(commands.runThreatLookup(investigationId, indicator, request, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}

/** Expansión desde el mapa: un módulo con su configuración por defecto sobre una entidad. */
export function useExpansionJob(investigationId: string) {
  const client = useQueryClient();
  const invalidate = useCallback(
    () => void client.invalidateQueries({ queryKey: keys.graph(investigationId) }),
    [client, investigationId],
  );
  const job = useJob(investigationId, invalidate);
  const start = useCallback(
    (entityId: string, option: ExpansionOption) =>
      job.start(Object.fromEntries(option.steps.map((step) => [step, true])), (channel) =>
        call(commands.expandEntity(investigationId, entityId, option.module, channel)),
      ),
    [job.start, investigationId],
  );
  return { ...job, start };
}
