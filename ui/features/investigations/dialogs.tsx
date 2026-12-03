import { useState } from "react";
import { Button } from "../../components/Button";
import { TextField } from "../../components/Field";
import { Modal } from "../../components/Modal";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useDeleteInvestigation, useDuplicateInvestigation } from "../../lib/queries";
import type { InvestigationSummary } from "../../lib/types";
import { LIMITS } from "./InvestigationForm";

interface Target {
  id: string;
  name: string;
}

export function DuplicateDialog({
  target,
  onClose,
  onDone,
}: {
  target: Target;
  onClose: () => void;
  onDone: (copy: InvestigationSummary) => void;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const duplicate = useDuplicateInvestigation();
  const [name, setName] = useState(() =>
    t("inv.duplicate.defaultName", { name: target.name }).slice(0, LIMITS.name),
  );

  const submit = () =>
    duplicate.mutate({ id: target.id, name }, { onSuccess: (copy) => onDone(copy) });

  return (
    <Modal
      title={t("inv.duplicate.title")}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="primary" onClick={submit} disabled={!name.trim() || duplicate.isPending}>
            {t("inv.duplicate.submit")}
          </Button>
        </>
      }
    >
      <p className="text-text-muted">{t("inv.duplicate.body")}</p>
      <TextField
        label={t("inv.field.name")}
        value={name}
        onChange={setName}
        maxLength={LIMITS.name}
        autoFocus
      />
      {duplicate.error && <Notice tone="error">{message(duplicate.error)}</Notice>}
    </Modal>
  );
}

/** Confirmación reforzada: hay que escribir el nombre exacto de la investigación. */
export function DeleteDialog({
  target,
  onClose,
  onDone,
}: {
  target: Target;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const remove = useDeleteInvestigation();
  const [confirmation, setConfirmation] = useState("");
  const matches = confirmation.trim() === target.name;

  return (
    <Modal
      title={t("inv.delete.title")}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            variant="danger"
            disabled={!matches || remove.isPending}
            onClick={() => remove.mutate(target.id, { onSuccess: onDone })}
          >
            {t("inv.delete.submit")}
          </Button>
        </>
      }
    >
      <Notice tone="error">{t("inv.delete.body")}</Notice>
      <div className="space-y-1.5">
        <p className="text-[13px]">{t("inv.delete.confirmLabel")}</p>
        <p className="select-all rounded bg-bg px-2 py-1 font-mono text-[12px]">{target.name}</p>
        <input
          aria-label={t("inv.delete.confirmLabel")}
          value={confirmation}
          onChange={(e) => setConfirmation(e.target.value)}
          className="h-9 w-full rounded border border-border bg-field px-3 text-[13px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
        />
      </div>
      {remove.error && <Notice tone="error">{message(remove.error)}</Notice>}
    </Modal>
  );
}
