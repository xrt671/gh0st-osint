import { useState } from "react";
import { Button } from "../../components/Button";
import { TextArea } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useAddNote, useDeleteNote, useNotes, useUpdateNote } from "../../lib/queries";
import type { Note } from "../../lib/types";
import { LIMITS } from "./InvestigationForm";

export function NotesTab({ investigationId }: { investigationId: string }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const notes = useNotes(investigationId);
  const add = useAddNote(investigationId);
  const [draft, setDraft] = useState("");

  return (
    <div className="space-y-6">
      <form
        className="space-y-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (!draft.trim()) return;
          add.mutate(draft, { onSuccess: () => setDraft("") });
        }}
      >
        <TextArea
          label={t("inv.detail.tab.notes")}
          value={draft}
          onChange={setDraft}
          maxLength={LIMITS.note}
          placeholder={t("notes.placeholder")}
          error={add.error ? message(add.error) : null}
          rows={3}
        />
        <div className="flex justify-end">
          <Button type="submit" variant="primary" disabled={!draft.trim() || add.isPending}>
            {t("notes.add")}
          </Button>
        </div>
      </form>

      {notes.isError && <Notice tone="error">{message(notes.error)}</Notice>}
      {notes.data?.length === 0 && (
        <p className="text-[13px] text-text-muted">{t("notes.empty")}</p>
      )}
      <ul className="space-y-3">
        {notes.data?.map((note) => (
          <NoteItem key={note.id} note={note} investigationId={investigationId} />
        ))}
      </ul>
    </div>
  );
}

function NoteItem({ note, investigationId }: { note: Note; investigationId: string }) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const update = useUpdateNote(investigationId);
  const remove = useDeleteNote(investigationId);
  const [editing, setEditing] = useState(false);
  const [body, setBody] = useState(note.body);
  const [confirming, setConfirming] = useState(false);
  const error = update.error ?? remove.error;

  return (
    <li className="rounded-md border border-border bg-surface-1 px-4 py-3">
      <div className="mb-2 flex items-center justify-between text-[12px] text-text-muted">
        <span>
          {formatDateTime(note.createdAt)}
          {note.updatedAt !== note.createdAt && (
            <span className="ml-2 italic">
              {t("notes.edited", { date: formatDateTime(note.updatedAt) })}
            </span>
          )}
        </span>
        {!editing && !confirming && (
          <span className="flex gap-1">
            <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
              {t("common.edit")}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setConfirming(true)}>
              {t("common.delete")}
            </Button>
          </span>
        )}
      </div>

      {editing ? (
        <div className="space-y-2">
          <TextArea
            label={t("common.edit")}
            value={body}
            onChange={setBody}
            maxLength={LIMITS.note}
            rows={4}
          />
          <div className="flex justify-end gap-2">
            <Button
              variant="ghost"
              onClick={() => {
                setBody(note.body);
                setEditing(false);
              }}
            >
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              disabled={!body.trim() || update.isPending}
              onClick={() =>
                update.mutate({ noteId: note.id, body }, { onSuccess: () => setEditing(false) })
              }
            >
              {t("common.save")}
            </Button>
          </div>
        </div>
      ) : (
        <p className="whitespace-pre-line text-[13px] leading-relaxed">{note.body}</p>
      )}

      {confirming && (
        <div className="mt-3 flex items-center justify-between gap-3 rounded border border-border bg-bg px-3 py-2 text-[12px]">
          <span>{t("notes.deleteConfirm")}</span>
          <span className="flex shrink-0 gap-1">
            <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={remove.isPending}
              onClick={() => remove.mutate(note.id)}
            >
              {t("common.delete")}
            </Button>
          </span>
        </div>
      )}
      {error && (
        <div className="mt-2">
          <Notice tone="error">{message(error)}</Notice>
        </div>
      )}
    </li>
  );
}
