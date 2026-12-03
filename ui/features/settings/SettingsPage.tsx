import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { useUiStore } from "../../app/ui-store";
import { LANGUAGES, type Language, useI18n } from "../../i18n";
import { useEngineInfo } from "../../lib/engine";
import { ApiKeysSettings } from "./ApiKeysSettings";
import { CustomSourcesSettings } from "./CustomSourcesSettings";
import { GeoSettings } from "./GeoSettings";
import { NetworkSettingsForm } from "./NetworkSettingsForm";
import { ThemeSettings } from "./ThemeSettings";
import { UpdateSettings } from "./UpdateSettings";

const SECTION = SECTIONS[12];

export function SettingsPage() {
  const { t } = useI18n();
  const language = useUiStore((s) => s.language);
  const setLanguage = useUiStore((s) => s.setLanguage);
  const engine = useEngineInfo();

  return (
    <div className="mx-auto max-w-3xl px-10 py-10">
      <PageHeader section={SECTION} />

      <Group title={t("settings.general")}>
        <div className="flex items-start justify-between gap-6 px-5 py-4">
          <div>
            <label htmlFor="language" className="text-[13px] font-medium">
              {t("settings.language")}
            </label>
            <p className="mt-0.5 text-[12px] text-text-muted">{t("settings.languageHint")}</p>
          </div>
          <select
            id="language"
            value={language}
            onChange={(e) => setLanguage(e.target.value as Language)}
            className="h-8 rounded border border-border bg-field px-2 text-[13px] text-text outline-none hover:border-border-strong focus:border-text-muted"
          >
            {LANGUAGES.map((lang) => (
              <option key={lang} value={lang}>
                {t(`settings.language.${lang}`)}
              </option>
            ))}
          </select>
        </div>
      </Group>

      <Group title={t("settings.appearance")}>
        <ThemeSettings />
      </Group>

      <Group title={t("settings.network")}>
        <NetworkSettingsForm />
      </Group>

      <Group title={t("settings.apiKeys")}>
        <ApiKeysSettings />
      </Group>

      <Group title={t("settings.custom")}>
        <CustomSourcesSettings />
      </Group>

      <Group title={t("settings.geo")}>
        <GeoSettings />
      </Group>

      <Group title={t("settings.storage")}>
        <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2 px-5 py-4 text-[13px]">
          <dt className="text-text-muted">{t("settings.dataDir")}</dt>
          <dd className="break-all font-mono text-[12px]">{engine.data?.dataDir ?? "—"}</dd>
          <dt className="text-text-muted">{t("settings.logDir")}</dt>
          <dd className="break-all font-mono text-[12px]">{engine.data?.logDir ?? "—"}</dd>
        </dl>
      </Group>

      <Group title={t("settings.update")}>
        <UpdateSettings />
      </Group>
    </div>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="panel mb-6">
      <h2 className="border-b border-border px-5 py-2.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-text-muted">
        {title}
      </h2>
      {children}
    </section>
  );
}
