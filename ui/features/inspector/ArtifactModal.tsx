import { useEffect, useId, useRef } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useArtifact } from "../../lib/queries";

/**
 * JSON indentado solo para leerlo; el SHA-256 mostrado corresponde al contenido original, que
 * se conserva sin cambios.
 */
function readable(content: string, mediaType: string, truncated: boolean): string {
  if (truncated || !mediaType.includes("json")) return content;
  try {
    return JSON.stringify(JSON.parse(content), null, 2);
  } catch {
    return content;
  }
}

/**
 * Respuesta original de una fuente. Se muestra siempre como texto (nunca se interpreta como
 * HTML): el contenido procede de terceros y no es de confianza.
 */
export function ArtifactModal({
  investigationId,
  artifactId,
  onClose,
}: {
  investigationId: string;
  artifactId: string;
  onClose: () => void;
}) {
  const { t, formatDateTime, formatBytes } = useI18n();
  const message = useErrorMessage();
  const artifact = useArtifact(investigationId, artifactId);
  const titleId = useId();
  const closeButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    closeButton.current?.focus();
  }, []);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-overlay backdrop-blur-[2px] p-8">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={(e) => e.key === "Escape" && onClose()}
        className="flex max-h-full w-full max-w-4xl flex-col rounded-md border border-border bg-surface-1 shadow-dialog"
      >
        <div className="flex items-center justify-between border-b border-border px-5 py-3">
          <h2 id={titleId} className="text-[14px] font-semibold">
            {t("artifact.title")}
          </h2>
          <Button ref={closeButton} size="sm" variant="ghost" onClick={onClose}>
            {t("common.close")}
          </Button>
        </div>
        {artifact.isPending && <p className="p-5 text-text-muted">{t("common.loading")}</p>}
        {artifact.isError && (
          <div className="p-5">
            <Notice tone="error">{message(artifact.error)}</Notice>
          </div>
        )}
        {artifact.data && (
          <>
            <dl className="grid grid-cols-[110px_1fr] gap-x-4 gap-y-1 border-b border-border px-5 py-3 text-[12px]">
              <dt className="text-text-muted">{t("artifact.request")}</dt>
              <dd className="break-all font-mono">{artifact.data.requestSummary}</dd>
              <dt className="text-text-muted">{t("artifact.fetched")}</dt>
              <dd>{formatDateTime(artifact.data.fetchedAt)}</dd>
              <dt className="text-text-muted">{t("artifact.size")}</dt>
              <dd>
                {formatBytes(artifact.data.sizeBytes)} · {artifact.data.mediaType}
              </dd>
              <dt className="text-text-muted">SHA-256</dt>
              <dd className="break-all font-mono">{artifact.data.sha256}</dd>
            </dl>
            {(artifact.data.binary || artifact.data.truncated) && (
              <div className="space-y-1 px-5 pt-3">
                {artifact.data.binary && <Notice tone="info">{t("artifact.binary")}</Notice>}
                {artifact.data.truncated && <Notice tone="info">{t("artifact.truncated")}</Notice>}
              </div>
            )}
            <pre className="min-h-0 flex-1 overflow-auto px-5 py-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
              {readable(artifact.data.content, artifact.data.mediaType, artifact.data.truncated)}
            </pre>
          </>
        )}
      </div>
    </div>
  );
}
