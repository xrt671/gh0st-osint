import type { OpsecProfile, SourceClass, Step } from "./types";

/**
 * Copia informativa de la política de `ghost-core` (opsec.rs) para avisar en la interfaz.
 * La decisión real la toma siempre el motor.
 */
const ALLOWED: Record<OpsecProfile, readonly SourceClass[]> = {
  strict: ["local", "third_party_passive"],
  standard: ["local", "third_party_passive", "target_indirect"],
  active: ["local", "third_party_passive", "target_indirect", "target_direct"],
};

export const STEP_CLASS: Record<Step, SourceClass> = {
  dns: "target_indirect",
  registration: "third_party_passive",
  certificate_transparency: "third_party_passive",
  asn: "third_party_passive",
  reverse_dns: "target_indirect",
  geolocation: "local",
  tls: "target_direct",
  email_address: "local",
  mail_dns: "target_indirect",
  dkim: "target_indirect",
  breaches: "third_party_passive",
  file_metadata: "local",
  lei: "third_party_passive",
  wikidata: "third_party_passive",
  virustotal: "third_party_passive",
  abusech: "third_party_passive",
  abuseipdb: "third_party_passive",
  otx: "third_party_passive",
  greynoise: "third_party_passive",
  internetdb: "third_party_passive",
  tor_exit: "third_party_passive",
  custom: "third_party_passive",
};

export function allows(profile: OpsecProfile, cls: SourceClass): boolean {
  return ALLOWED[profile].includes(cls);
}
