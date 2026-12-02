import { useNavigate } from "@tanstack/react-router";
import { type ReactNode, useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useExportInvestigation } from "../../lib/queries";
import { DeleteDialog, DuplicateDialog } from "./dialogs";

interface Target {
  id: string;
  name: string;
}

type Feedback = { tone: "success" | "error"; text: string } | null;

/**
 * Acciones sobre una investigación (duplicar, exportar, eliminar) compartidas por el listado y
 * el detalle. Devuelve los manejadores y los elementos (diálogos y avisos) que hay que pintar.
 */
export function useInvestigationActions(options: { afterDelete?: () => void } = {}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const navigate = useNavigate();
  const { activeInvestigationId, setActiveInvestigation } = useUiStore();
  const exporter = useExportInvestigation();
  const [duplicating, setDuplicating] = useState<Target | null>(null);
  const [deleting, setDeleting] = useState<Target | null>(null);
  const [feedback, setFeedback] = useState<Feedback>(null);

  const exportInvestigation = (target: Target) => {
    setFeedback(null);
    exporter.mutate(
      { id: target.id, dialogTitle: t("inv.dialog.export") },
      {
        onSuccess: (path) => {
          if (path) setFeedback({ tone: "success", text: t("inv.exported", { path }) });
        },
        onError: (error) => setFeedback({ tone: "error", text: message(error) }),
      },
    );
  };

  const elements: ReactNode = (
    <>
      {feedback && (
        <Notice tone={feedback.tone} action={<DismissButton onClick={() => setFeedback(null)} />}>
          {feedback.text}
        </Notice>
      )}
      {duplicating && (
        <DuplicateDialog
          target={duplicating}
          onClose={() => setDuplicating(null)}
          onDone={(copy) => {
            setDuplicating(null);
            setActiveInvestigation(copy.id);
            void navigate({
              to: "/investigations/$investigationId",
              params: { investigationId: copy.id },
            });
          }}
        />
      )}
      {deleting && (
        <DeleteDialog
          target={deleting}
          onClose={() => setDeleting(null)}
          onDone={() => {
            if (activeInvestigationId === deleting.id) setActiveInvestigation(null);
            setDeleting(null);
            options.afterDelete?.();
          }}
        />
      )}
    </>
  );

  return {
    duplicate: setDuplicating,
    remove: setDeleting,
    exportInvestigation,
    exporting: exporter.isPending,
    elements,
  };
}

function DismissButton({ onClick }: { onClick: () => void }) {
  const { t } = useI18n();
  return (
    <button type="button" onClick={onClick} className="text-[12px] text-text-muted hover:text-text">
      {t("common.close")}
    </button>
  );
}
