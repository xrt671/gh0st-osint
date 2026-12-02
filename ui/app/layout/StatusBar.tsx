import { Kbd } from "../../components/Kbd";
import { useI18n } from "../../i18n";
import { useEngineInfo } from "../../lib/engine";

export function StatusBar() {
  const { t } = useI18n();
  return (
    <footer className="flex h-6 shrink-0 items-center gap-4 border-t border-border bg-surface-1 px-3 font-mono text-[11px] text-text-muted">
      <EngineIndicator />
      <span className="ml-auto flex items-center gap-1.5">
        <Kbd>Ctrl K</Kbd> {t("shell.commands")}
      </span>
    </footer>
  );
}

function EngineIndicator() {
  const { t } = useI18n();
  const engine = useEngineInfo();

  if (engine.isPending) return <span>{t("engine.connecting")}</span>;

  if (engine.isError) {
    const message = engine.error.message || t("engine.unknownError");
    return (
      <span role="alert" className="truncate text-text" title={message}>
        <span aria-hidden className="mr-1.5 inline-block size-1.5 rounded-full bg-accent-hover" />
        {t("engine.error", { message })}
      </span>
    );
  }

  const info = engine.data;
  return (
    <span title={`${info.dataDir}\n${info.logDir}`}>
      <span aria-hidden className="mr-1.5 inline-block size-1.5 rounded-full bg-text-muted" />
      {t("engine.ready", {
        version: info.version,
        profile: info.buildProfile,
        os: info.os,
        arch: info.arch,
      })}
    </span>
  );
}
