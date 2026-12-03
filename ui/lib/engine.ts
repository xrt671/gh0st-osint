import { useQuery } from "@tanstack/react-query";
import { type AppInfo_Serialize as AppInfo, commands, type DetachableView } from "../bindings";
import type { AppError } from "./types";

/**
 * Error normalizado de una llamada al motor. Un `invoke` rechazado puede traer un `AppError`
 * del comando o un string de Tauri (comando desconocido, permiso denegado por capabilities…),
 * y ambos llegan por el mismo canal.
 */
export class EngineError extends Error {
  readonly code: AppError["code"];
  readonly field: string | null;
  readonly reason: string | null;
  /** Dato para el mensaje traducido (una ruta, una versión). */
  readonly detail: string | null;

  constructor(error: unknown) {
    const appError = asAppError(error);
    super(appError?.message || describeError(error));
    this.name = "EngineError";
    this.code = appError?.code ?? "internal";
    this.field = appError?.field ?? null;
    this.reason = appError?.reason ?? null;
    this.detail = appError?.detail ?? null;
  }
}

function asAppError(error: unknown): AppError | null {
  if (typeof error === "object" && error !== null && "code" in error && "message" in error) {
    return error as AppError;
  }
  return null;
}

/** Texto legible para cualquier fallo. Nunca devuelve una cadena vacía. */
export function describeError(error: unknown): string {
  if (error instanceof Error && error.message.trim()) return error.message;
  if (typeof error === "object" && error !== null && "message" in error) {
    const message = (error as { message: unknown }).message;
    if (typeof message === "string" && message.trim()) return message;
  }
  const text =
    typeof error === "string"
      ? error
      : typeof error === "object" && error !== null
        ? JSON.stringify(error)
        : String(error);
  return text.trim() || "Error desconocido del motor";
}

type CommandResult<T> = { status: "ok"; data: T } | { status: "error"; error: AppError };

/** Convierte el resultado tipado de un comando en un valor o una excepción `EngineError`. */
export async function call<T>(promise: Promise<CommandResult<T>>): Promise<T> {
  let result: CommandResult<T>;
  try {
    result = await promise;
  } catch (error) {
    throw new EngineError(error);
  }
  if (result.status === "error") throw new EngineError(result.error);
  return result.data;
}

/** Información del motor (versión, plataforma, rutas). */
export function useEngineInfo() {
  return useQuery<AppInfo, EngineError>({
    queryKey: ["engine", "info"],
    queryFn: () => call(commands.appInfo()),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
}

/** Abre una vista en su ventana independiente. Devuelve el mensaje de error, si lo hay. */
export async function openViewWindow(view: DetachableView): Promise<string | null> {
  try {
    await call(commands.openViewWindow(view));
    return null;
  } catch (error) {
    return describeError(error);
  }
}
