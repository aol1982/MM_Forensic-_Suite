import type { EngineConnection } from "../types";

/** true cuando la interfaz corre dentro de la ventana de Tauri. */
export const isTauri = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

interface EngineStatus {
  info: EngineConnection | null;
  error: string | null;
}

/**
 * Obtiene la dirección y el token del motor.
 * - En Tauri: los entrega el proceso Rust que lanzó el sidecar.
 * - En navegador (desarrollo): variables VITE_ENGINE_URL / VITE_ENGINE_TOKEN.
 */
export async function resolveEngine(): Promise<EngineStatus> {
  if (isTauri()) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<EngineStatus>("engine_status");
  }
  const base = import.meta.env.VITE_ENGINE_URL as string | undefined;
  const token = import.meta.env.VITE_ENGINE_TOKEN as string | undefined;
  if (!base || !token) {
    return { info: null, error: "Define VITE_ENGINE_URL y VITE_ENGINE_TOKEN en frontend/.env" };
  }
  return {
    info: { base_url: base, ws_url: base.replace(/^http/, "ws") + "/ws", token, version: "dev" },
    error: null,
  };
}

/** Escucha el evento `engine://ready` emitido por Rust cuando el sidecar arranca. */
export async function onEngineEvent(
  name: "engine://ready" | "engine://terminated" | "engine://error" | "engine://stderr",
  cb: (payload: unknown) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {};
  const { listen } = await import("@tauri-apps/api/event");
  return listen(name, (e) => cb(e.payload));
}

export async function restartEngine(): Promise<void> {
  if (!isTauri()) return;
  const { invoke } = await import("@tauri-apps/api/core");
  await invoke("restart_engine");
}

export class EngineClient {
  constructor(private readonly conn: EngineConnection) {}

  private async request<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const res = await fetch(this.conn.base_url + path, {
      method,
      headers: {
        Authorization: `Bearer ${this.conn.token}`,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      let detail = res.statusText;
      try {
        detail = (await res.json()).detail ?? detail;
      } catch {
        /* respuesta sin JSON */
      }
      throw new Error(`${res.status}: ${detail}`);
    }
    return res.json() as Promise<T>;
  }

  get<T>(path: string) {
    return this.request<T>("GET", path);
  }

  post<T>(path: string, body?: unknown) {
    return this.request<T>("POST", path, body);
  }

  openSocket(): WebSocket {
    return new WebSocket(`${this.conn.ws_url}?token=${encodeURIComponent(this.conn.token)}`);
  }
}
