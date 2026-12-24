#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::Child;
use std::sync::Mutex;

use serde_json::{json, Value};

const PIPE_PATH: &str = r"\\.\pipe\lucidwall-ipc";

struct IconCache(Mutex<HashMap<String, Option<String>>>);
struct DaemonChild(Mutex<Option<Child>>);

const ICON_AUDIT_PNG: &[u8] = include_bytes!("../icons/icon-audit.png");
const ICON_INTERACTIVE_PNG: &[u8] = include_bytes!("../icons/icon-interactive.png");
const ICON_BYPASS_PNG: &[u8] = include_bytes!("../icons/icon-bypass.png");

fn apply_mode_icon(app: &tauri::AppHandle, mode: &str) {
    use tauri::image::Image;
    use tauri::Manager;

    let bytes = match mode {
        "interactive" => ICON_INTERACTIVE_PNG,
        "bypass" => ICON_BYPASS_PNG,
        _ => ICON_AUDIT_PNG,
    };

    if let Ok(img) = Image::from_bytes(bytes) {
        if let Some(tray) = app.tray_by_id("main-tray") {
            let _ = tray.set_icon(Some(img.clone()));
        }
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.set_icon(img);
        }
    }
}

#[cfg(windows)]
fn spawn_bundled_daemon() -> Option<Child> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [
        exe_dir.join("core-daemon.exe"),
        exe_dir.join("core-daemon-x86_64-pc-windows-msvc.exe"),
        exe_dir.join("../../../target/release/core-daemon.exe"),
        exe_dir.join("../../../target/debug/core-daemon.exe"),
    ];

    let bin = candidates.iter().find(|p| p.exists())?;
    Command::new(bin)
        .arg("--wfp")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()
}

#[tauri::command]
fn lw_enable_wfp_service() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe_dir = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .parent()
            .ok_or("Impossible de trouver le dossier de l'app")?
            .to_path_buf();

        let daemon_bin = [
            exe_dir.join("core-daemon.exe"),
            exe_dir.join("core-daemon-x86_64-pc-windows-msvc.exe"),
            exe_dir.join("../../../target/release/core-daemon.exe"),
            exe_dir.join("../../../target/debug/core-daemon.exe"),
        ]
        .into_iter()
        .find(|p| p.exists())
        .ok_or("core-daemon.exe introuvable")?;

        let bin_str = daemon_bin.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!(
            "$inner = \"sc.exe stop LucidWallDaemon 2>$null | Out-Null; \
             sc.exe delete LucidWallDaemon 2>$null | Out-Null; \
             Start-Sleep -Milliseconds 400; \
             sc.exe create LucidWallDaemon binPath= '`\"{bin_str}`\" --wfp' start= auto DisplayName= 'LucidWall Firewall Daemon'; \
             sc.exe failure LucidWallDaemon reset= 60 actions= restart/3000/restart/5000/''; \
             sc.exe start LucidWallDaemon\"; \
             Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command',$inner)"
        );

        let status = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| e.to_string())?;

        if status.success() {
            Ok("Demande d’élévation envoyée. Le service Windows LucidWallDaemon (--wfp) va démarrer.".to_string())
        } else {
            Err("Élévation annulée ou refusée.".to_string())
        }
    }
    #[cfg(not(windows))]
    {
        Err("Disponible uniquement sous Windows".to_string())
    }
}

#[cfg(not(windows))]
fn spawn_bundled_daemon() -> Option<Child> {
    None
}

fn send_ipc(payload: Value) -> Result<Value, String> {
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE_PATH)
        .map_err(|e| format!("Daemon pipe unreachable: {e}"))?;

    let mut line = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    line.push('\n');
    pipe.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    pipe.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(pipe);
    let mut resp = String::new();
    reader.read_line(&mut resp).map_err(|e| e.to_string())?;
    serde_json::from_str(resp.trim()).map_err(|e| format!("Invalid daemon response: {e}"))
}

#[tauri::command]
fn lw_get_status() -> Result<Value, String> {
    send_ipc(json!({ "type": "get_status" }))
}

#[tauri::command]
fn lw_set_mode(app: tauri::AppHandle, mode: String, reason: String) -> Result<Value, String> {
    apply_mode_icon(&app, &mode);
    send_ipc(json!({ "type": "set_mode", "mode": mode, "reason": reason }))
}

#[tauri::command]
fn lw_list_flows(limit: usize) -> Result<Value, String> {
    let resp = send_ipc(json!({ "type": "list_flows", "limit": limit }))?;
    Ok(resp.get("flows").cloned().unwrap_or_else(|| json!([])))
}

#[tauri::command]
fn lw_list_rules() -> Result<Value, String> {
    let resp = send_ipc(json!({ "type": "list_rules" }))?;
    Ok(resp.get("rules").cloned().unwrap_or_else(|| json!([])))
}

#[tauri::command]
fn lw_upsert_rule(rule: Value) -> Result<Value, String> {
    send_ipc(json!({ "type": "upsert_rule", "rule": rule }))
}

#[tauri::command]
fn lw_delete_rule(rule_id: String) -> Result<Value, String> {
    send_ipc(json!({ "type": "delete_rule", "rule_id": rule_id }))
}

#[cfg(windows)]
fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = exe_path.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Drawing; \
         $ic = [System.Drawing.Icon]::ExtractAssociatedIcon('{escaped}'); \
         if ($ic) {{ \
           $bmp = $ic.ToBitmap(); \
           $ms = New-Object System.IO.MemoryStream; \
           $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); \
           [Convert]::ToBase64String($ms.ToArray()); \
           $ms.Dispose(); $bmp.Dispose(); $ic.Dispose(); \
         }}"
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;

    if !out.status.success() {
        return None;
    }
    let b64 = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if b64.is_empty() {
        None
    } else {
        Some(format!("data:image/png;base64,{b64}"))
    }
}

#[cfg(not(windows))]
fn extract_exe_icon_data_url(_exe_path: &str) -> Option<String> {
    None
}

#[tauri::command]
async fn lw_get_app_icon(
    path: String,
    cache: tauri::State<'_, IconCache>,
) -> Result<Option<String>, String> {
    if path.is_empty() || path.starts_with('<') || !Path::new(&path).exists() {
        return Ok(None);
    }
    let key = path.to_ascii_lowercase();
    if let Some(hit) = cache.0.lock().expect("icon cache poisoned").get(&key) {
        return Ok(hit.clone());
    }

    let extracted = tauri::async_runtime::spawn_blocking(move || extract_exe_icon_data_url(&path))
        .await
        .ok()
        .flatten();

    cache
        .0
        .lock()
        .expect("icon cache poisoned")
        .insert(key, extracted.clone());

    Ok(extracted)
}

#[cfg(windows)]
const AUTOSTART_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const AUTOSTART_VALUE_NAME: &str = "LucidWall";

#[tauri::command]
fn lw_get_autostart() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("reg")
            .args(["query", AUTOSTART_REG_KEY, "/v", AUTOSTART_VALUE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[tauri::command]
fn lw_set_autostart(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let exe_val = format!("\"{}\"", exe.to_string_lossy());
            let out = Command::new("reg")
                .args([
                    "add",
                    AUTOSTART_REG_KEY,
                    "/v",
                    AUTOSTART_VALUE_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &exe_val,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err("Impossible d'activer le démarrage automatique".to_string());
            }
            Ok(true)
        } else {
            let _ = Command::new("reg")
                .args([
                    "delete",
                    AUTOSTART_REG_KEY,
                    "/v",
                    AUTOSTART_VALUE_NAME,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            Ok(false)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Ok(false)
    }
}

#[tauri::command]
fn lw_show_alert_popup(app: tauri::AppHandle) {
    use tauri::{Manager, PhysicalPosition};
    if let Some(popup) = app.get_webview_window("alert-popup") {
        if let Ok(Some(monitor)) = popup.current_monitor() {
            let size = monitor.size();
            let scale = monitor.scale_factor();
            let margin = (18.0 * scale) as i32;
            let taskbar = (52.0 * scale) as i32;
            let pw = (400.0 * scale) as i32;
            let ph = (208.0 * scale) as i32;
            let x = (size.width as i32) - pw - margin;
            let y = (size.height as i32) - ph - taskbar;
            let _ = popup.set_position(PhysicalPosition::new(x.max(0), y.max(0)));
        }
        let _ = popup.show();
    }
}

#[tauri::command]
fn lw_hide_alert_popup(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(popup) = app.get_webview_window("alert-popup") {
        let _ = popup.hide();
    }
}

#[tauri::command]
fn lw_open_main(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
    if let Some(popup) = app.get_webview_window("alert-popup") {
        let _ = popup.hide();
    }
}

fn main() {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use tauri::{Manager, WindowEvent};

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(IconCache(Mutex::new(HashMap::new())))
        .manage(DaemonChild(Mutex::new(None)))
        .setup(|app| {
            // Zero-setup : si le daemon ne répond pas encore (pas de service Windows actif),
            // on lance automatiquement core-daemon.exe en arrière-plan (sans fenêtre console).
            if send_ipc(json!({ "type": "get_status" })).is_err() {
                if let Some(child) = spawn_bundled_daemon() {
                    if let Some(state) = app.try_state::<DaemonChild>() {
                        *state.0.lock().expect("daemon child lock poisoned") = Some(child);
                    }
                }
            }
            let open_i = MenuItem::with_id(app, "open", "Ouvrir LucidWall", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let mode_audit =
                MenuItem::with_id(app, "mode_audit", "Mode : Observer", true, None::<&str>)?;
            let mode_interactive = MenuItem::with_id(
                app,
                "mode_interactive",
                "Mode : Protéger",
                true,
                None::<&str>,
            )?;
            let mode_bypass = MenuItem::with_id(
                app,
                "mode_bypass",
                "Mode : Pause (Kill-Switch)",
                true,
                None::<&str>,
            )?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "Quitter", true, None::<&str>)?;

            let menu = Menu::with_items(
                app,
                &[
                    &open_i,
                    &sep1,
                    &mode_audit,
                    &mode_interactive,
                    &mode_bypass,
                    &sep2,
                    &quit_i,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("LucidWall — Pare-feu applicatif")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                    "mode_audit" => {
                        apply_mode_icon(app, "audit");
                        let _ = send_ipc(json!({
                            "type": "set_mode",
                            "mode": "audit",
                            "reason": "tray_menu"
                        }));
                    }
                    "mode_interactive" => {
                        apply_mode_icon(app, "interactive");
                        let _ = send_ipc(json!({
                            "type": "set_mode",
                            "mode": "interactive",
                            "reason": "tray_menu"
                        }));
                    }
                    "mode_bypass" => {
                        apply_mode_icon(app, "bypass");
                        let _ = send_ipc(json!({
                            "type": "set_mode",
                            "mode": "bypass",
                            "reason": "tray_menu"
                        }));
                    }
                    "quit" => {
                        if let Some(state) = app.try_state::<DaemonChild>() {
                            if let Some(mut child) =
                                state.0.lock().expect("daemon child lock poisoned").take()
                            {
                                let _ = child.kill();
                                let _ = child.wait();
                            }
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(win) = tray.app_handle().get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Fermer la fenêtre masque l'app dans la zone de notification au lieu de la quitter.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            lw_get_status,
            lw_set_mode,
            lw_list_flows,
            lw_list_rules,
            lw_upsert_rule,
            lw_delete_rule,
            lw_get_app_icon,
            lw_get_autostart,
            lw_set_autostart,
            lw_show_alert_popup,
            lw_hide_alert_popup,
            lw_open_main,
            lw_enable_wfp_service
        ])
        .run(tauri::generate_context!())
        .expect("error while running LucidWall Tauri UI");
}
