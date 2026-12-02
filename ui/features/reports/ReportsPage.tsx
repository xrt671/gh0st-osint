import { Link } from "@tanstack/react-router";
import { FileDown, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { commands } from "../../bindings";
import { Button } from "../../components/Button";
import { TextArea, TextField } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { LANGUAGES, type Language, reportLabels, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { call, type EngineError } from "../../lib/engine";
import { useErrorMessage } from "../../lib/errors";
import { useReportPreview } from "../../lib/queries";
import type {
  Classification,
  InvestigationSummary,
  ReportFormat,
  ReportOptions,
  ReportSummary,
} from "../../lib/types";

const SECTION = SECTIONS.find((s) => s.id === "reports") ?? SECTIONS[0];

const CLASSIFICATIONS: Classification[] = ["clear", "green", "amber", "amber_strict", "red"];
const FORMATS: ReportFormat[] = ["pdf", "html", "json"];
const PREVIEW: (keyof ReportSummary)[] = [
  "targets",
  "facts",
  "relationships",
  "runs",
  "sources",
  "threats",
  "decisions",
  "notes",
  "evidence",
];
const MAX_TITLE = 200;
const MAX_AUTHOR = 120;
const MAX_CONCLUSIONS = 20_000;

export const DEFAULT_REPORT_OPTIONS: ReportOptions = {
  minConfidence: 0,
  includeRefuted: false,
  includeInferred: true,
  includeNotes: true,
  includeEvidence: true,
  includeBreaches: false,
};

/** Nombres de producto de los módulos (no se traducen), para la tabla de ejecuciones. */
function moduleLabels(): Record<string, string> {
  return Object.fromEntries(SECTIONS.map((s) => [`module.${s.id}`, s.label]));
}

export function ReportsPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();
  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <ReportForm key={active.id} investigation={active} />
      ) : (
        <div className="max-w-md">
          <Notice tone="info">
            {t("reports.needInvestigation")}{" "}
            <Link to="/investigations" className="underline">
              {t("domain.goInvestigations")}
            </Link>
          </Notice>
        </div>
      )}
    </div>
  );
}

function ReportForm({ investigation }: { investigation: InvestigationSummary }) {
  const { t, lang } = useI18n();
  const message = useErrorMessage();
  const [title, setTitle] = useState(() => t("reports.defaultTitle", { name: investigation.name }));
  const [author, setAuthor] = useState("");
  const [classification, setClassification] = useState<Classification>("amber");
  const [language, setLanguage] = useState<Language>(lang);
  const [conclusions, setConclusions] = useState("");
  const [redact, setRedact] = useState(false);
  const [options, setOptions] = useState<ReportOptions>(DEFAULT_REPORT_OPTIONS);
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  const [result, setResult] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const preview = useReportPreview(investigation.id, options);

  const toggle = (key: keyof Omit<ReportOptions, "minConfidence">) =>
    setOptions((o) => ({ ...o, [key]: !o[key] }));

  const exportAs = async (format: ReportFormat) => {
    setBusy(format);
    setResult(null);
    try {
      const path = await call(
        commands.exportReport(
          investigation.id,
          {
            format,
            title,
            author: author.trim() || null,
            classification,
            conclusions,
            language,
            redactEmails: redact,
            options,
            labels: { ...reportLabels(language), ...moduleLabels() },
          },
          t("reports.export.title"),
        ),
      );
      if (path) setResult({ tone: "success", text: t("reports.saved", { path }) });
    } catch (error) {
      setResult({ tone: "error", text: message(error as EngineError) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="grid max-w-5xl grid-cols-[minmax(0,1fr)_280px] gap-8">
      <div className="space-y-5">
        <div className="grid grid-cols-[2fr_1fr] gap-4">
          <TextField
            label={t("reports.form.title")}
            value={title}
            onChange={setTitle}
            maxLength={MAX_TITLE}
          />
          <TextField
            label={t("reports.form.author")}
            value={author}
            onChange={setAuthor}
            maxLength={MAX_AUTHOR}
            optional
          />
        </div>
        <div className="grid grid-cols-[2fr_1fr] gap-4">
          <label className="space-y-1.5">
            <span className="block text-[13px] font-medium">
              {t("reports.form.classification")}
            </span>
            <select
              value={classification}
              onChange={(e) => setClassification(e.target.value as Classification)}
              className="h-9 w-full rounded border border-border bg-bg px-2 text-[13px]"
            >
              {CLASSIFICATIONS.map((c) => (
                <option key={c} value={c}>
                  {t(`reports.tlp.${c}`)}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1.5">
            <span className="block text-[13px] font-medium">{t("reports.form.language")}</span>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value as Language)}
              className="h-9 w-full rounded border border-border bg-bg px-2 text-[13px]"
            >
              {LANGUAGES.map((l) => (
                <option key={l} value={l}>
                  {t(`reports.lang.${l}`)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <TextArea
          label={t("reports.form.conclusions")}
          value={conclusions}
          onChange={setConclusions}
          maxLength={MAX_CONCLUSIONS}
          rows={8}
          optional
          hint={t("reports.form.conclusionsHint")}
        />

        <fieldset className="space-y-2 rounded-md border border-border p-4">
          <legend className="px-1 text-[13px] font-medium">{t("reports.options")}</legend>
          <Check
            label={t("reports.opt.inferred")}
            checked={options.includeInferred}
            onChange={() => toggle("includeInferred")}
          />
          <Check
            label={t("reports.opt.refuted")}
            checked={options.includeRefuted}
            onChange={() => toggle("includeRefuted")}
          />
          <Check
            label={t("reports.opt.notes")}
            checked={options.includeNotes}
            onChange={() => toggle("includeNotes")}
          />
          <Check
            label={t("reports.opt.evidence")}
            checked={options.includeEvidence}
            onChange={() => toggle("includeEvidence")}
          />
          <Check
            label={t("reports.opt.breaches")}
            hint={t("reports.opt.breachesHint")}
            checked={options.includeBreaches}
            onChange={() => toggle("includeBreaches")}
          />
          <Check
            label={t("reports.opt.redact")}
            checked={redact}
            onChange={() => setRedact((v) => !v)}
          />
          <label className="flex items-center gap-3 pt-1 text-[13px]">
            <span>
              {t("reports.opt.minConfidence", {
                value: `${Math.round((options.minConfidence ?? 0) * 100)}%`,
              })}
            </span>
            <input
              type="range"
              min={0}
              max={100}
              step={5}
              value={Math.round((options.minConfidence ?? 0) * 100)}
              onChange={(e) =>
                setOptions((o) => ({ ...o, minConfidence: Number(e.target.value) / 100 }))
              }
              className="w-40 accent-[#a3262d]"
            />
          </label>
        </fieldset>

        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            {FORMATS.map((format) => (
              <Button
                key={format}
                variant={format === "pdf" ? "primary" : "secondary"}
                icon={<FileDown aria-hidden className="size-4" />}
                disabled={busy !== null}
                onClick={() => void exportAs(format)}
              >
                {busy === format ? t("reports.exporting") : t(`reports.export.${format}`)}
              </Button>
            ))}
          </div>
          <p className="text-[12px] text-text-muted">{t("reports.formats")}</p>
          {result && <Notice tone={result.tone}>{result.text}</Notice>}
        </div>
      </div>

      <aside className="space-y-4">
        <section className="rounded-md border border-border bg-surface-1 p-4">
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("reports.preview")}
          </h3>
          {preview.isError && <Notice tone="error">{message(preview.error)}</Notice>}
          <dl className="grid grid-cols-[1fr_auto] gap-y-1 text-[13px]">
            {PREVIEW.map((key) => (
              <div key={key} className="contents">
                <dt className="text-text-muted">{t(`reports.preview.${key}`)}</dt>
                <dd className="text-right font-mono">{preview.data?.[key] ?? "—"}</dd>
              </div>
            ))}
          </dl>
        </section>
        <p className="flex gap-2 text-[12px] text-text-muted">
          <ShieldCheck aria-hidden className="mt-0.5 size-4 shrink-0" />
          {t("reports.privacy")}
        </p>
      </aside>
    </div>
  );
}

function Check({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: () => void;
}) {
  return (
    <label className="flex items-start gap-2 text-[13px]">
      <input type="checkbox" checked={checked} onChange={onChange} className="mt-1" />
      <span>
        {label}
        {hint && <span className="block text-[12px] text-text-muted">{hint}</span>}
      </span>
    </label>
  );
}
