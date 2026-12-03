import { useCallback } from "react";
import { hasKey, useI18n } from "../i18n";
import { describeError, EngineError } from "./engine";

/** Mensaje traducido para un error del motor (por su código estable). */
export function useErrorMessage(): (error: unknown) => string {
  const { t } = useI18n();
  return useCallback(
    (error: unknown) => {
      if (!(error instanceof EngineError)) return describeError(error);
      if (error.code === "invalid_input" && error.reason) {
        const key = `error.field.${error.reason}`;
        if (hasKey(key)) return t(key);
      }
      const key = `error.${error.code}`;
      return hasKey(key) ? t(key, { detail: error.detail ?? "" }) : error.message;
    },
    [t],
  );
}

/** Error de validación de un campo concreto, si el error lo es. */
export function fieldError(error: unknown, field: string): EngineError | null {
  return error instanceof EngineError && error.code === "invalid_input" && error.field === field
    ? error
    : null;
}
