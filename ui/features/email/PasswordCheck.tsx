import { LockKeyhole, ShieldCheck, ShieldX } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useCheckPassword } from "../../lib/queries";

/**
 * Pwned Passwords por k-anonymity. Solo sale del equipo el prefijo del SHA-1; el campo se
 * vacía al comprobar y el resultado no se guarda en la investigación.
 */
export function PasswordCheck() {
  const { t, lang } = useI18n();
  const message = useErrorMessage();
  const check = useCheckPassword();
  const [password, setPassword] = useState("");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!password || check.isPending) return;
    const value = password;
    setPassword("");
    check.mutate(value);
  };

  const count = check.data?.count;
  return (
    <section className="rounded-md border border-border bg-surface-1 px-4 py-3">
      <h3 className="mb-1 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        <LockKeyhole aria-hidden className="size-3.5" />
        {t("email.password.title")}
      </h3>
      <p className="mb-2 text-[11px] text-text-muted">{t("email.password.hint")}</p>
      <form onSubmit={submit} className="flex gap-2" noValidate>
        <label htmlFor="pwned-password" className="sr-only">
          {t("email.password.label")}
        </label>
        <input
          id="pwned-password"
          type="password"
          value={password}
          onChange={(e) => {
            setPassword(e.target.value);
            if (check.data || check.error) check.reset();
          }}
          autoComplete="off"
          spellCheck={false}
          className="h-8 min-w-0 flex-1 rounded border border-border bg-field px-2 text-[13px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
        />
        <Button type="submit" size="sm" variant="secondary" disabled={!password || check.isPending}>
          {check.isPending ? t("email.password.checking") : t("email.password.check")}
        </Button>
      </form>
      {count !== undefined && (
        <p role="status" className="mt-2 flex items-center gap-1.5 text-[12px]">
          {count > 0 ? (
            <>
              <ShieldX aria-hidden className="size-3.5 text-danger" />
              {t("email.password.found", { count: new Intl.NumberFormat(lang).format(count) })}
            </>
          ) : (
            <>
              <ShieldCheck aria-hidden className="size-3.5" />
              {t("email.password.notFound")}
            </>
          )}
        </p>
      )}
      {check.error && (
        <div className="mt-2">
          <Notice tone="error">{message(check.error)}</Notice>
        </div>
      )}
    </section>
  );
}
