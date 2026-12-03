import { describe, expect, it } from "vitest";
import { call, describeError, EngineError } from "./engine";

describe("describeError", () => {
  it("usa el mensaje de un AppError", () => {
    expect(describeError({ code: "internal", message: "fallo del motor" })).toBe("fallo del motor");
  });

  it("acepta el string con el que Tauri rechaza un comando no permitido", () => {
    expect(describeError("app_info not allowed")).toBe("app_info not allowed");
  });

  it("nunca devuelve un mensaje vacío", () => {
    expect(describeError({ code: "internal" })).not.toBe("");
    expect(describeError("")).toBe("Error desconocido del motor");
  });
});

describe("call", () => {
  it("devuelve los datos de un resultado correcto", async () => {
    await expect(call(Promise.resolve({ status: "ok" as const, data: 42 }))).resolves.toBe(42);
  });

  it("convierte el error tipado en EngineError con su código y campo", async () => {
    const result = Promise.resolve({
      status: "error" as const,
      error: {
        code: "invalid_input" as const,
        message: "x",
        field: "name",
        reason: "empty",
        detail: null,
      },
    });
    const error = await call(result).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(EngineError);
    expect((error as EngineError).code).toBe("invalid_input");
    expect((error as EngineError).field).toBe("name");
  });

  it("convierte un rechazo de Tauri en un error interno legible", async () => {
    const error = await call(Promise.reject("not allowed")).catch((e: unknown) => e);
    expect((error as EngineError).code).toBe("internal");
    expect((error as EngineError).message).toBe("not allowed");
  });
});
