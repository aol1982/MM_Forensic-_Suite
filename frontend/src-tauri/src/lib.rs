//! Proceso principal de Tauri: lanza el motor forense (sidecar Python),
//! captura su puerto y token, y los entrega a la interfaz React.
//!
//! Flujo:
//!   1. Se genera un token aleatorio y se pasa al sidecar por variable de entorno
//!      (no por argumentos, para que no aparezca en la lista de procesos).
//!   2. El sidecar imprime `FORENSIC_ENGINE_READY {"port":..}` en stdout.
//!   3. Rust guarda puerto + token y emite `engine://ready` a la interfaz.
//!   4. React llama a `engine_info` y abre HTTP + WebSocket contra 127.0.0.1.
//!   5. Al cerrar la app se mata el sidecar; si Rust muere, el sidecar detecta
//!      el cierre de stdin (`--parent-watch`) y termina solo.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

const READY_PREFIX: &str = "FORENSIC_ENGINE_READY ";
const SIDECAR_NAME: &str = "forensic-engine";

#[derive(Clone, Serialize)]
pub struct EngineInfo {
    pub base_url: String,
    pub ws_url: String,
    pub token: String,
    pub version: String,
}

#[derive(Deserialize)]
struct ReadyLine {
    port: u16,
    version: Option<String>,
}

#[derive(Default)]
struct EngineState {
    info: Mutex<Option<EngineInfo>>,
    child: Mutex<Option<CommandChild>>,
    last_error: Mutex<Option<String>>,
}

#[derive(Serialize)]
struct EngineStatus {
    info: Option<EngineInfo>,
    error: Option<String>,
}

#[tauri::command]
fn engine_status(state: State<'_, EngineState>) -> EngineStatus {
    EngineStatus {
        info: state.info.lock().unwrap().clone(),
        error: state.last_error.lock().unwrap().clone(),
    }
}

#[tauri::command]
fn restart_engine(app: AppHandle) -> Result<(), String> {
    stop_engine(&app);
    spawn_engine(&app).map_err(|e| e.to_string())
}

#[cfg(windows)]
const ADB_NAME: &str = "adb.exe";
#[cfg(not(windows))]
const ADB_NAME: &str = "adb";

/// Carpeta `platform-tools` que el instalador copia junto a la aplicación.
fn bundled_platform_tools(app: &AppHandle) -> Option<std::path::PathBuf> {
    let dir = app.path().resource_dir().ok()?.join("platform-tools");
    if dir.join(ADB_NAME).is_file() {
        Some(dir)
    } else {
        None
    }
}

fn spawn_engine(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());

    let mut command = app
        .shell()
        .sidecar(SIDECAR_NAME)?
        .args(["--parent-watch"])
        .env("FE_TOKEN", &token);

    // ADB incluido en el instalador: el motor lo recibe por variables de entorno propias
    // del proceso, así no hace falta configurar nada en el sistema.
    if let Some(dir) = bundled_platform_tools(app) {
        let adb = dir.join(ADB_NAME);
        let mut paths = vec![dir.clone()];
        if let Some(current) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&current));
        }
        command = command
            .env("MMFS_PLATFORM_TOOLS", &dir)
            .env("MMFS_ADB", &adb);
        if let Ok(joined) = std::env::join_paths(paths) {
            command = command.env("PATH", joined);
        }
    }

    // iLEAPP y ALEAPP incluidos en el instalador (decodificación ampliada).
    if let Ok(dir) = app.path().resource_dir() {
        let leapp = dir.join("leapp");
        if leapp.is_dir() {
            command = command.env("MMFS_LEAPP_DIR", &leapp);
        }
    }

    let (mut rx, child) = command.spawn()?;

    let state = app.state::<EngineState>();
    *state.child.lock().unwrap() = Some(child);
    *state.last_error.lock().unwrap() = None;

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                CommandEvent::Stdout(bytes) => {
                    let line = String::from_utf8_lossy(&bytes);
                    if let Some(json) = line.trim().strip_prefix(READY_PREFIX) {
                        match serde_json::from_str::<ReadyLine>(json) {
                            Ok(ready) => {
                                let info = EngineInfo {
                                    base_url: format!("http://127.0.0.1:{}", ready.port),
                                    ws_url: format!("ws://127.0.0.1:{}/ws", ready.port),
                                    token: token.clone(),
                                    version: ready.version.unwrap_or_default(),
                                };
                                *handle.state::<EngineState>().info.lock().unwrap() = Some(info.clone());
                                let _ = handle.emit("engine://ready", info);
                            }
                            Err(err) => {
                                let _ = handle.emit("engine://stderr", format!("Línea READY inválida: {err}"));
                            }
                        }
                    }
                }
                CommandEvent::Stderr(bytes) => {
                    let line = String::from_utf8_lossy(&bytes).to_string();
                    eprintln!("[motor] {}", line.trim_end());
                    let _ = handle.emit("engine://stderr", line);
                }
                CommandEvent::Error(err) => {
                    *handle.state::<EngineState>().last_error.lock().unwrap() = Some(err.clone());
                    let _ = handle.emit("engine://error", err);
                }
                CommandEvent::Terminated(payload) => {
                    eprintln!("[motor] terminó con código {:?}", payload.code);
                    let st = handle.state::<EngineState>();
                    *st.info.lock().unwrap() = None;
                    *st.child.lock().unwrap() = None;
                    *st.last_error.lock().unwrap() =
                        Some(format!("El motor terminó (código {:?})", payload.code));
                    let _ = handle.emit("engine://terminated", payload.code);
                }
                _ => {}
            }
        }
    });
    Ok(())
}

fn stop_engine(app: &AppHandle) {
    let state = app.state::<EngineState>();
    if let Some(child) = state.child.lock().unwrap().take() {
        let _ = child.kill();
    }
    *state.info.lock().unwrap() = None;
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(EngineState::default())
        .invoke_handler(tauri::generate_handler![engine_status, restart_engine])
        .setup(|app| {
            // FE_EXTERNAL_ENGINE=1 -> no lanzar sidecar (motor ejecutado a mano en desarrollo).
            if std::env::var("FE_EXTERNAL_ENGINE").is_err() {
                if let Err(err) = spawn_engine(app.handle()) {
                    let msg = format!("No se pudo lanzar el motor: {err}");
                    *app.state::<EngineState>().last_error.lock().unwrap() = Some(msg);
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error al construir la aplicación")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                stop_engine(app);
            }
        });
}
