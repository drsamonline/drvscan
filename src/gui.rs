#![windows_subsystem = "windows"]

use drvscan::{core, platform, state};

use core::DriverRecord;
use platform::to_wide;
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    GetLastError, COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, MAX_PATH, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, InvalidateRect, RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER, DT_LEFT,
    DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, FF_MODERN, FIXED_PITCH, FW_BOLD, FW_NORMAL,
    FW_SEMIBOLD, HBRUSH, HDC, HFONT, HPEN, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, ICC_BAR_CLASSES, ICC_WIN95_CLASSES, INITCOMMONCONTROLSEX,
    ODS_DISABLED, ODS_FOCUS, ODS_SELECTED, TOOLTIPS_CLASSW, TTF_IDISHWND, TTF_SUBCLASS,
    TTM_ADDTOOLW, TTS_ALWAYSTIP, TTTOOLINFOW,
};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowTextLengthW, GetWindowTextW, LoadCursorW, LoadIconW, MessageBoxW, MoveWindow,
    PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetWindowTextW,
    ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX,
    BS_OWNERDRAW, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_GETLBTEXT, CB_GETLBTEXTLEN,
    CB_RESETCONTENT, CB_SETCURSEL, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, ES_AUTOHSCROLL,
    ES_MULTILINE, ES_READONLY, IDC_ARROW, IDI_APPLICATION, MB_ICONERROR, MB_ICONINFORMATION, MB_OK,
    MINMAXINFO, MSG, PM_REMOVE, SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLOREDIT,
    WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_PAINT, WM_SETFONT, WM_SIZE, WNDCLASSEXW, WS_CHILD, WS_HSCROLL,
    WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const WM_APP_TASK_DONE: u32 = WM_APP + 1;

const ID_COMBO_CLASS: i32 = 101;
const ID_CHK_THIRD_PARTY: i32 = 102;
const ID_BTN_SCAN: i32 = 103;
const ID_BTN_CHECK_UPDATES: i32 = 104;
const ID_BTN_AUDIT: i32 = 105;
const ID_BTN_SYSINFO: i32 = 106;
const ID_BTN_BOOST: i32 = 107;
const ID_BTN_FIX_AUDIO: i32 = 108;
const ID_BTN_FIX_NET: i32 = 109;
const ID_BTN_FIX_DEVICES: i32 = 110;
const ID_BTN_FIX_GHOST: i32 = 111;
const ID_BTN_FIX_DISPLAY: i32 = 118;
const ID_BTN_INSTALL_UPDATES: i32 = 119;
const ID_BTN_EXPORT: i32 = 120;
const ID_EDIT_BACKUP_DIR: i32 = 112;
const ID_BTN_BROWSE: i32 = 113;
const ID_BTN_BACKUP: i32 = 114;
const ID_BTN_VERIFY: i32 = 115;
const ID_BTN_RESTORE: i32 = 116;
const ID_EDIT_OUTPUT: i32 = 117;

const BST_UNCHECKED: WPARAM = 0;
const BST_CHECKED: WPARAM = 1;

// Dark-Slate Palette (Win32 COLORREF = 0x00BBGGRR)
const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const COL_BG: COLORREF = rgb(0x0F, 0x14, 0x20); // #0F1420
const COL_CARD: COLORREF = rgb(0x17, 0x1E, 0x2E); // #171E2E
const COL_BORDER: COLORREF = rgb(0x28, 0x34, 0x4E); // #28344E
const COL_RESULTS: COLORREF = rgb(0x0B, 0x10, 0x1B); // #0B101B
const COL_TEXT: COLORREF = rgb(0xF1, 0xF5, 0xF9); // #F1F5F9
const COL_MUTED: COLORREF = rgb(0x94, 0xA3, 0xB8); // #94A3B8

const COL_INDIGO: COLORREF = rgb(0x5B, 0x6C, 0xFF); // #5B6CFF
const COL_EMERALD: COLORREF = rgb(0x10, 0xB9, 0x81); // #10B981
const COL_AMBER: COLORREF = rgb(0xF5, 0x9E, 0x0B); // #F59E0B
const COL_CYAN: COLORREF = rgb(0x22, 0xD3, 0xEE); // #22D3EE
const COL_SLATE: COLORREF = rgb(0x1E, 0x29, 0x3B); // #1E293B
const COL_PILL_BUSY: COLORREF = rgb(0xF5, 0x9E, 0x0B);
const COL_PILL_OK: COLORREF = rgb(0x10, 0xB9, 0x81);
const COL_PILL_ERR: COLORREF = rgb(0xEF, 0x44, 0x44);

#[derive(Clone, Copy)]
struct CardRect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl CardRect {
    const fn zero() -> Self {
        Self {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }
    }
}

enum TaskPayload {
    Scan(Result<Vec<DriverRecord>, String>),
    Audit(Result<Vec<DriverRecord>, String>),
    CheckUpdates(core::UpdateCheckReport),
    InstallUpdates(core::UpdateInstallReport),
    Export(Result<(usize, String), String>),
    SysInfo(core::SystemSummary),
    Boost(core::PowerPlanReport),
    Fix(core::FixReport),
    Backup(Result<(core::BackupManifest, String), String>),
    Verify(Result<core::VerifyReport, String>),
    Restore(core::RestoreReport),
}

struct AppUi {
    hwnd_main: HWND,
    hwnd_lbl_class: HWND,
    hwnd_combo_class: HWND,
    hwnd_chk_third_party: HWND,
    hwnd_btn_scan: HWND,
    hwnd_btn_updates: HWND,
    hwnd_btn_install_updates: HWND,
    hwnd_btn_audit: HWND,
    hwnd_btn_sysinfo: HWND,
    hwnd_btn_boost: HWND,
    hwnd_btn_fix_audio: HWND,
    hwnd_btn_fix_net: HWND,
    hwnd_btn_fix_devices: HWND,
    hwnd_btn_fix_ghost: HWND,
    hwnd_btn_fix_display: HWND,
    hwnd_lbl_folder: HWND,
    hwnd_edit_backup: HWND,
    hwnd_btn_browse: HWND,
    hwnd_btn_backup: HWND,
    hwnd_btn_verify: HWND,
    hwnd_btn_restore: HWND,
    hwnd_btn_export: HWND,
    hwnd_edit_output: HWND,
    font_title: HFONT,
    font_ui: HFONT,
    font_bold: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    brush_card: HBRUSH,
    brush_results: HBRUSH,
    pen_border: HPEN,
    card_top: CardRect,
    card_rescue: CardRect,
    card_backup: CardRect,
    card_results: CardRect,
    cached_drivers: Vec<DriverRecord>,
    status_pill: String,
    status_color: COLORREF,
    boost_high_active: bool,
    busy: bool,
    test_mode: bool,
}

static mut APP_PTR: *mut AppUi = null_mut();

fn enable_dark_titlebar(hwnd: HWND) {
    unsafe {
        let dll = to_wide("dwmapi.dll");
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return;
        }
        let proc_name = b"DwmSetWindowAttribute\0";
        let proc = GetProcAddress(module, proc_name.as_ptr());
        if let Some(func) = proc {
            type DwmSetWindowAttributeFn =
                unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
            let dwm_fn: DwmSetWindowAttributeFn = std::mem::transmute(func);
            let dark: i32 = 1;
            let size = std::mem::size_of::<i32>() as u32;
            // DWMWA_USE_IMMUTABLE_DARK_MODE (20 on Win11/20H1+, 19 on earlier Win10)
            let hr = dwm_fn(hwnd, 20, (&dark as *const i32) as *const c_void, size);
            if hr != 0 {
                let _ = dwm_fn(hwnd, 19, (&dark as *const i32) as *const c_void, size);
            }
        }
    }
}

fn set_window_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn get_window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

fn show_message(hwnd: HWND, title: &str, msg: &str, flags: u32) {
    let t = to_wide(title);
    let m = to_wide(msg);
    unsafe {
        MessageBoxW(hwnd, m.as_ptr(), t.as_ptr(), flags);
    }
}

fn add_tooltip(hwnd_tooltip: HWND, hwnd_parent: HWND, target: HWND, text: &str) {
    if hwnd_tooltip.is_null() || target.is_null() {
        return;
    }
    let mut wide = to_wide(text);
    let mut ti: TTTOOLINFOW = unsafe { std::mem::zeroed() };
    ti.cbSize = std::mem::size_of::<TTTOOLINFOW>() as u32;
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = hwnd_parent;
    ti.uId = target as usize;
    ti.lpszText = wide.as_mut_ptr();
    unsafe {
        SendMessageW(
            hwnd_tooltip,
            TTM_ADDTOOLW,
            0,
            (&ti as *const TTTOOLINFOW) as LPARAM,
        );
    }
}

fn create_ctrl(
    class_name: &str,
    text: &str,
    style: u32,
    parent: HWND,
    id: i32,
    inst: HINSTANCE,
    font: HFONT,
) -> HWND {
    let cls = to_wide(class_name);
    let txt = to_wide(text);
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            txt.as_ptr(),
            style,
            0,
            0,
            0,
            0,
            parent,
            id as isize as _,
            inst,
            null(),
        )
    };
    if !hwnd.is_null() && !font.is_null() {
        unsafe {
            SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
        }
    }
    hwnd
}

fn selected_class_filter(combo: HWND) -> Option<String> {
    unsafe {
        let sel = SendMessageW(combo, CB_GETCURSEL, 0, 0);
        if sel <= 0 {
            return None;
        }
        let len = SendMessageW(combo, CB_GETLBTEXTLEN, sel as WPARAM, 0);
        if len <= 0 {
            return None;
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        SendMessageW(
            combo,
            CB_GETLBTEXT,
            sel as WPARAM,
            buf.as_mut_ptr() as LPARAM,
        );
        let text = String::from_utf16_lossy(&buf[..len as usize]);
        if text.eq_ignore_ascii_case("All Classes") {
            None
        } else {
            Some(text)
        }
    }
}

fn is_third_party_checked(chk: HWND) -> bool {
    unsafe { SendMessageW(chk, BM_GETCHECK, 0, 0) == BST_CHECKED as isize }
}

fn populate_class_combo(combo: HWND, drivers: &[DriverRecord], preferred: &str) {
    unsafe {
        SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        let all_w = to_wide("All Classes");
        SendMessageW(combo, CB_ADDSTRING, 0, all_w.as_ptr() as LPARAM);

        let classes = core::unique_classes(drivers);
        let mut sel_idx: isize = 0;
        for (i, cls) in classes.iter().enumerate() {
            let w = to_wide(cls);
            SendMessageW(combo, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
            if !preferred.is_empty() && cls.eq_ignore_ascii_case(preferred) {
                sel_idx = (i + 1) as isize;
            }
        }
        SendMessageW(combo, CB_SETCURSEL, sel_idx as WPARAM, 0);
    }
}

fn layout_controls(ui: &mut AppUi, width: i32, height: i32) {
    let margin = 14;
    let content_w = (width - margin * 2).max(400);
    let header_h = 56;
    let top_h = 84;
    let rescue_h = 58;
    let backup_h = 58;

    let top_y = header_h + 6;
    let rescue_y = top_y + top_h + 10;
    let backup_y = rescue_y + rescue_h + 10;
    let results_y = backup_y + backup_h + 10;
    let results_h = (height - results_y - margin).max(140);

    ui.card_top = CardRect {
        x: margin,
        y: top_y,
        w: content_w,
        h: top_h,
    };
    ui.card_rescue = CardRect {
        x: margin,
        y: rescue_y,
        w: content_w,
        h: rescue_h,
    };
    ui.card_backup = CardRect {
        x: margin,
        y: backup_y,
        w: content_w,
        h: backup_h,
    };
    ui.card_results = CardRect {
        x: margin,
        y: results_y,
        w: content_w,
        h: results_h,
    };

    let pad = 12;
    let btn_h = 28;
    let row1_y = top_y + 22;
    let row2_y = top_y + 52;

    unsafe {
        // Card 1: Row 1 (Filter controls) + Row 2 (Action buttons)
        MoveWindow(ui.hwnd_lbl_class, margin + pad, row1_y + 3, 40, 20, 1);
        MoveWindow(ui.hwnd_combo_class, margin + pad + 44, row1_y, 175, 220, 1);
        MoveWindow(
            ui.hwnd_chk_third_party,
            margin + pad + 230,
            row1_y + 2,
            130,
            22,
            1,
        );

        let gap = 8;
        let btn_w6 = ((content_w - pad * 2 - gap * 5) / 6).max(88);
        let mut bx = margin + pad;
        for btn in [
            ui.hwnd_btn_scan,
            ui.hwnd_btn_updates,
            ui.hwnd_btn_install_updates,
            ui.hwnd_btn_audit,
            ui.hwnd_btn_sysinfo,
            ui.hwnd_btn_boost,
        ] {
            MoveWindow(btn, bx, row2_y, btn_w6, btn_h, 1);
            bx += btn_w6 + gap;
        }

        // Card 2: Rescue & Hot-Fix Tools
        let rescue_btn_y = rescue_y + 22;
        let rescue_btn_w = ((content_w - pad * 2 - gap * 4) / 5).max(95);
        let mut rx = margin + pad;
        for btn in [
            ui.hwnd_btn_fix_audio,
            ui.hwnd_btn_fix_net,
            ui.hwnd_btn_fix_display,
            ui.hwnd_btn_fix_devices,
            ui.hwnd_btn_fix_ghost,
        ] {
            MoveWindow(btn, rx, rescue_btn_y, rescue_btn_w, btn_h, 1);
            rx += rescue_btn_w + gap;
        }

        // Card 3: Backup, Verify & Offline Restore
        let b_y = backup_y + 22;
        let w_browse = 78;
        let w_backup = 114;
        let w_verify = 108;
        let w_restore = 88;
        let w_export = 96;
        let lbl_w = 48;
        let right_edge = margin + content_w - pad;
        let edit_x = margin + pad + lbl_w;
        let btns_total = w_browse + w_backup + w_verify + w_restore + w_export + gap * 5;
        let edit_w = (right_edge - btns_total - edit_x).max(120);

        MoveWindow(ui.hwnd_lbl_folder, margin + pad, b_y + 4, lbl_w - 4, 20, 1);
        MoveWindow(ui.hwnd_edit_backup, edit_x, b_y + 2, edit_w, 24, 1);
        let mut bkx = edit_x + edit_w + gap;
        MoveWindow(ui.hwnd_btn_browse, bkx, b_y, w_browse, btn_h, 1);
        bkx += w_browse + gap;
        MoveWindow(ui.hwnd_btn_backup, bkx, b_y, w_backup, btn_h, 1);
        bkx += w_backup + gap;
        MoveWindow(ui.hwnd_btn_verify, bkx, b_y, w_verify, btn_h, 1);
        bkx += w_verify + gap;
        MoveWindow(ui.hwnd_btn_restore, bkx, b_y, w_restore, btn_h, 1);
        bkx += w_restore + gap;
        MoveWindow(ui.hwnd_btn_export, bkx, b_y, w_export, btn_h, 1);

        // Card 4: Results edit box inside #0B101B card
        MoveWindow(
            ui.hwnd_edit_output,
            margin + 10,
            results_y + 24,
            content_w - 20,
            results_h - 32,
            1,
        );
    }
}

fn set_status_pill(ui: &mut AppUi, text: &str, color: COLORREF) {
    ui.status_pill = text.to_string();
    ui.status_color = color;
    unsafe {
        let mut rect: RECT = std::mem::zeroed();
        GetClientRect(ui.hwnd_main, &mut rect);
        rect.bottom = 60;
        InvalidateRect(ui.hwnd_main, &rect, 0);
    }
}

fn persist_ui_state(
    ui: &AppUi,
    scan_count: Option<usize>,
    tp_count: Option<usize>,
    old_count: Option<usize>,
) {
    if ui.test_mode {
        return;
    }
    let mut st = state::load_state();
    st.last_class_filter = selected_class_filter(ui.hwnd_combo_class).unwrap_or_default();
    st.third_party_only = is_third_party_checked(ui.hwnd_chk_third_party);
    st.last_backup_dir = get_window_text(ui.hwnd_edit_backup).trim().to_string();
    if let Some(c) = scan_count {
        st.last_scan_count = c;
    }
    if let Some(c) = tp_count {
        st.last_third_party_count = c;
    }
    if let Some(c) = old_count {
        st.last_old_count = c;
    }
    st.last_run_utc = core::current_utc_iso();
    let _ = state::save_state(&st, false);
}

fn spawn_task<F>(ui: &mut AppUi, status_msg: &str, work: F)
where
    F: FnOnce() -> TaskPayload + Send + 'static,
{
    if ui.busy {
        return;
    }
    ui.busy = true;
    set_status_pill(ui, status_msg, COL_PILL_BUSY);
    let hwnd_raw = ui.hwnd_main as usize;
    std::thread::spawn(move || {
        let payload = work();
        let boxed = Box::into_raw(Box::new(payload));
        unsafe {
            PostMessageW(hwnd_raw as HWND, WM_APP_TASK_DONE, 0, boxed as LPARAM);
        }
    });
}

fn handle_task_done(ui: &mut AppUi, payload: TaskPayload) {
    ui.busy = false;
    match payload {
        TaskPayload::Scan(Ok(drivers)) => {
            let current_filter = selected_class_filter(ui.hwnd_combo_class).unwrap_or_default();
            populate_class_combo(ui.hwnd_combo_class, &drivers, &current_filter);
            ui.cached_drivers = drivers;
            let tp_only = is_third_party_checked(ui.hwnd_chk_third_party);
            let cls = selected_class_filter(ui.hwnd_combo_class);
            let filtered = core::filter_drivers(&ui.cached_drivers, cls.as_deref(), tp_only);
            set_window_text(ui.hwnd_edit_output, &core::format_drivers_table(&filtered));
            let tp_count = filtered.iter().filter(|d| d.is_third_party).count();
            set_status_pill(
                ui,
                &format!("{} drivers ({} 3rd-party)", filtered.len(), tp_count),
                COL_PILL_OK,
            );
            persist_ui_state(ui, Some(filtered.len()), Some(tp_count), None);
        }
        TaskPayload::Scan(Err(e)) => {
            set_status_pill(ui, "Scan Failed", COL_PILL_ERR);
            show_message(
                ui.hwnd_main,
                "drvscan - Scan Error",
                &e,
                MB_OK | MB_ICONERROR,
            );
        }
        TaskPayload::Audit(Ok(drivers)) => {
            let current_filter = selected_class_filter(ui.hwnd_combo_class).unwrap_or_default();
            populate_class_combo(ui.hwnd_combo_class, &drivers, &current_filter);
            ui.cached_drivers = drivers;
            let report = core::audit_drivers(&ui.cached_drivers, core::current_utc_date());
            set_window_text(ui.hwnd_edit_output, &core::format_audit_report(&report));
            let ok = report.problem_devices == 0 && report.missing_driver_devices == 0;
            set_status_pill(
                ui,
                &format!(
                    "Audit: {} err, {} unsigned, {} >3y",
                    report.problem_devices, report.unsigned_drivers, report.old_drivers
                ),
                if ok { COL_PILL_OK } else { COL_PILL_BUSY },
            );
            persist_ui_state(
                ui,
                Some(report.total_drivers),
                Some(report.third_party_drivers),
                Some(report.old_drivers),
            );
        }
        TaskPayload::Audit(Err(e)) => {
            set_status_pill(ui, "Audit Failed", COL_PILL_ERR);
            show_message(
                ui.hwnd_main,
                "drvscan - Audit Error",
                &e,
                MB_OK | MB_ICONERROR,
            );
        }
        TaskPayload::CheckUpdates(report) => {
            set_window_text(ui.hwnd_edit_output, &core::format_update_check(&report));
            if report.ok {
                set_status_pill(
                    ui,
                    &format!("Updates: {} available", report.updates_available),
                    COL_PILL_OK,
                );
            } else {
                set_status_pill(ui, "Update Check Failed", COL_PILL_ERR);
            }
        }
        TaskPayload::InstallUpdates(report) => {
            set_window_text(
                ui.hwnd_edit_output,
                &core::format_update_install_report(&report),
            );
            if report.ok {
                set_status_pill(
                    ui,
                    &format!("Installed {} update(s)", report.installed),
                    COL_PILL_OK,
                );
            } else {
                set_status_pill(ui, "Update Install Failed", COL_PILL_ERR);
            }
        }
        TaskPayload::Export(Ok((count, path))) => {
            set_window_text(
                ui.hwnd_edit_output,
                &format!(
                    "Driver Export Complete\r\n=======================\r\nDrivers exported: {count}\r\nFile: {path}\r\n"
                ),
            );
            set_status_pill(ui, &format!("Exported {count} drivers"), COL_PILL_OK);
        }
        TaskPayload::Export(Err(e)) => {
            set_status_pill(ui, "Export Failed", COL_PILL_ERR);
            show_message(
                ui.hwnd_main,
                "drvscan - Export Error",
                &e,
                MB_OK | MB_ICONERROR,
            );
        }
        TaskPayload::SysInfo(sys) => {
            set_window_text(ui.hwnd_edit_output, &core::format_sysinfo(&sys));
            set_status_pill(
                ui,
                &format!("{} | {}% RAM", sys.architecture, sys.memory_load_percent),
                COL_PILL_OK,
            );
        }
        TaskPayload::Boost(report) => {
            set_window_text(
                ui.hwnd_edit_output,
                &core::format_power_plan_report(&report),
            );
            if report.ok {
                ui.boost_high_active = report.requested_mode == "high-perf";
                set_window_text(
                    ui.hwnd_btn_boost,
                    if ui.boost_high_active {
                        "Balanced Mode"
                    } else {
                        "Game Boost"
                    },
                );
                set_status_pill(
                    ui,
                    &format!("Plan: {}", report.active_plan_name),
                    COL_PILL_OK,
                );
            } else {
                set_status_pill(ui, "Power Plan Error", COL_PILL_ERR);
            }
        }
        TaskPayload::Fix(report) => {
            set_window_text(ui.hwnd_edit_output, &core::format_fix_report(&report));
            set_status_pill(
                ui,
                &format!(
                    "Fix {}: {}",
                    report.target,
                    if report.ok { "OK" } else { "Note" }
                ),
                if report.ok {
                    COL_PILL_OK
                } else {
                    COL_PILL_BUSY
                },
            );
        }
        TaskPayload::Backup(Ok((manifest, folder))) => {
            let msg = format!(
                "Driver Backup Complete\r\n======================\r\nDestination:   {}\r\nDrivers saved: {}\r\nFiles copied:  {}\r\nTotal bytes:   {}\r\nManifest:      {}\r\n",
                folder,
                manifest.driver_count,
                manifest.total_files,
                manifest.total_bytes,
                PathBuf::from(&folder).join("backup-manifest.json").display()
            );
            set_window_text(ui.hwnd_edit_output, &msg);
            set_status_pill(
                ui,
                &format!("Backed up {} drivers", manifest.driver_count),
                COL_PILL_OK,
            );
            persist_ui_state(ui, None, None, None);
        }
        TaskPayload::Backup(Err(e)) => {
            set_status_pill(ui, "Backup Failed", COL_PILL_ERR);
            show_message(
                ui.hwnd_main,
                "drvscan - Backup Error",
                &e,
                MB_OK | MB_ICONERROR,
            );
        }
        TaskPayload::Verify(Ok(report)) => {
            set_window_text(ui.hwnd_edit_output, &core::format_verify_report(&report));
            if report.ok {
                set_status_pill(
                    ui,
                    &format!("Verified {} files", report.verified_files),
                    COL_PILL_OK,
                );
            } else {
                set_status_pill(
                    ui,
                    &format!(
                        "Verify Failed ({} bad)",
                        report.missing_files.len() + report.mismatched_files.len()
                    ),
                    COL_PILL_ERR,
                );
            }
        }
        TaskPayload::Verify(Err(e)) => {
            set_status_pill(ui, "Verify Failed", COL_PILL_ERR);
            show_message(
                ui.hwnd_main,
                "drvscan - Verify Error",
                &e,
                MB_OK | MB_ICONERROR,
            );
        }
        TaskPayload::Restore(report) => {
            set_window_text(ui.hwnd_edit_output, &core::format_restore_report(&report));
            set_status_pill(
                ui,
                if report.ok {
                    "Restore Complete"
                } else {
                    "Restore Failed"
                },
                if report.ok { COL_PILL_OK } else { COL_PILL_ERR },
            );
        }
    }
}

fn handle_browse(ui: &AppUi) {
    let title = to_wide("Select Driver Backup / Restore Folder");
    let mut display_name = [0u16; MAX_PATH as usize];
    let mut bi: BROWSEINFOW = unsafe { std::mem::zeroed() };
    bi.hwndOwner = ui.hwnd_main;
    bi.pszDisplayName = display_name.as_mut_ptr();
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    unsafe {
        let pidl = SHBrowseForFolderW(&bi);
        if !pidl.is_null() {
            let mut path_buf = [0u16; MAX_PATH as usize];
            if SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0 {
                let len = path_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(path_buf.len());
                let path = String::from_utf16_lossy(&path_buf[..len]);
                set_window_text(ui.hwnd_edit_backup, &path);
                persist_ui_state(ui, None, None, None);
            }
            CoTaskMemFree(pidl as *const _);
        }
    }
}

fn button_colors(ctrl_id: i32) -> (COLORREF, COLORREF) {
    match ctrl_id {
        ID_BTN_SCAN | ID_BTN_CHECK_UPDATES | ID_BTN_EXPORT => (COL_INDIGO, COL_TEXT),
        ID_BTN_BACKUP | ID_BTN_RESTORE | ID_BTN_SYSINFO | ID_BTN_INSTALL_UPDATES => {
            (COL_EMERALD, rgb(0x07, 0x13, 0x0E))
        }
        ID_BTN_AUDIT | ID_BTN_FIX_AUDIO | ID_BTN_FIX_NET | ID_BTN_FIX_DISPLAY
        | ID_BTN_FIX_DEVICES | ID_BTN_FIX_GHOST => (COL_AMBER, rgb(0x14, 0x0E, 0x04)),
        ID_BTN_BOOST => (COL_CYAN, rgb(0x06, 0x14, 0x1A)),
        _ => (COL_SLATE, COL_TEXT),
    }
}

fn adjust_color(c: COLORREF, delta: i32) -> COLORREF {
    let r = ((c & 0xFF) as i32 + delta).clamp(0, 255) as u8;
    let g = (((c >> 8) & 0xFF) as i32 + delta).clamp(0, 255) as u8;
    let b = (((c >> 16) & 0xFF) as i32 + delta).clamp(0, 255) as u8;
    rgb(r, g, b)
}

unsafe fn draw_owner_button(ui: &AppUi, dis: &DRAWITEMSTRUCT) {
    let (base_bg, fg) = button_colors(dis.CtlID as i32);
    let state = dis.itemState;
    let bg = if (state & ODS_DISABLED) != 0 {
        COL_SLATE
    } else if (state & ODS_SELECTED) != 0 {
        adjust_color(base_bg, -28)
    } else {
        base_bg
    };
    let border_col = if (state & ODS_FOCUS) != 0 {
        COL_TEXT
    } else {
        adjust_color(bg, 22)
    };

    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let bg_card_brush = ui.brush_card;
    FillRect(hdc, &rc, bg_card_brush);

    let brush = CreateSolidBrush(bg);
    let pen = CreatePen(PS_SOLID, 1, border_col);
    let old_brush = SelectObject(hdc, brush as _);
    let old_pen = SelectObject(hdc, pen as _);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 8, 8);
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(brush as _);
    DeleteObject(pen as _);

    let label = get_window_text(dis.hwndItem);
    let mut wlabel = to_wide(&label);
    let old_font = SelectObject(hdc, ui.font_bold as _);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(
        hdc,
        if (state & ODS_DISABLED) != 0 {
            COL_MUTED
        } else {
            fg
        },
    );
    let mut text_rc = rc;
    DrawTextW(
        hdc,
        wlabel.as_mut_ptr(),
        (wlabel.len().saturating_sub(1)) as i32,
        &mut text_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    SelectObject(hdc, old_font);
}

unsafe fn draw_card(
    hdc: HDC,
    card: CardRect,
    fill: HBRUSH,
    border: HPEN,
    title: &str,
    font: HFONT,
) {
    if card.w <= 0 || card.h <= 0 {
        return;
    }
    let old_b = SelectObject(hdc, fill as _);
    let old_p = SelectObject(hdc, border as _);
    RoundRect(
        hdc,
        card.x,
        card.y,
        card.x + card.w,
        card.y + card.h,
        10,
        10,
    );
    SelectObject(hdc, old_b);
    SelectObject(hdc, old_p);

    let mut wtitle = to_wide(title);
    let old_f = SelectObject(hdc, font as _);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, COL_MUTED);
    let mut trc = RECT {
        left: card.x + 12,
        top: card.y + 4,
        right: card.x + card.w - 12,
        bottom: card.y + 20,
    };
    DrawTextW(
        hdc,
        wtitle.as_mut_ptr(),
        (wtitle.len().saturating_sub(1)) as i32,
        &mut trc,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    SelectObject(hdc, old_f);
}

unsafe fn paint_window(ui: &AppUi, hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut client);
    FillRect(hdc, &client, ui.brush_bg);

    // Header banner: title + subtitle + live status pill
    SetBkMode(hdc, TRANSPARENT as i32);
    let old_f = SelectObject(hdc, ui.font_title as _);
    SetTextColor(hdc, COL_TEXT);
    let mut t_rc = RECT {
        left: 16,
        top: 8,
        right: 320,
        bottom: 34,
    };
    let mut title = to_wide("drvscan");
    DrawTextW(
        hdc,
        title.as_mut_ptr(),
        (title.len().saturating_sub(1)) as i32,
        &mut t_rc,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    SelectObject(hdc, ui.font_ui as _);
    SetTextColor(hdc, COL_MUTED);
    let mut s_rc = RECT {
        left: 16,
        top: 32,
        right: 480,
        bottom: 52,
    };
    let mut sub = to_wide("Driver Inventory, Health Audit, Rescue & Backup");
    DrawTextW(
        hdc,
        sub.as_mut_ptr(),
        (sub.len().saturating_sub(1)) as i32,
        &mut s_rc,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    // Status pill on top-right
    let pill_w = 240.min((client.right - 340).max(150));
    let pill_rc = RECT {
        left: client.right - 14 - pill_w,
        top: 15,
        right: client.right - 14,
        bottom: 43,
    };
    let pill_brush = CreateSolidBrush(COL_CARD);
    let pill_pen = CreatePen(PS_SOLID, 1, ui.status_color);
    let ob = SelectObject(hdc, pill_brush as _);
    let op = SelectObject(hdc, pill_pen as _);
    RoundRect(
        hdc,
        pill_rc.left,
        pill_rc.top,
        pill_rc.right,
        pill_rc.bottom,
        14,
        14,
    );
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    DeleteObject(pill_brush as _);
    DeleteObject(pill_pen as _);

    SelectObject(hdc, ui.font_bold as _);
    SetTextColor(hdc, ui.status_color);
    let mut p_txt = to_wide(&ui.status_pill);
    let mut p_txt_rc = pill_rc;
    DrawTextW(
        hdc,
        p_txt.as_mut_ptr(),
        (p_txt.len().saturating_sub(1)) as i32,
        &mut p_txt_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    SelectObject(hdc, old_f);

    // Cards
    draw_card(
        hdc,
        ui.card_top,
        ui.brush_card,
        ui.pen_border,
        "DRIVER INVENTORY, UPDATES & PERFORMANCE",
        ui.font_bold,
    );
    draw_card(
        hdc,
        ui.card_rescue,
        ui.brush_card,
        ui.pen_border,
        "RESCUE & HOT-FIX TOOLS",
        ui.font_bold,
    );
    draw_card(
        hdc,
        ui.card_backup,
        ui.brush_card,
        ui.pen_border,
        "BACKUP, VERIFY & OFFLINE RESTORE",
        ui.font_bold,
    );
    draw_card(
        hdc,
        ui.card_results,
        ui.brush_results,
        ui.pen_border,
        "RESULTS",
        ui.font_bold,
    );

    EndPaint(hwnd, &ps);
}

fn make_font(face: &str, height: i32, weight: u32, pitch_family: u32) -> HFONT {
    let w = to_wide(face);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            pitch_family,
            w.as_ptr(),
        )
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            enable_dark_titlebar(hwnd);
            let inst = GetModuleHandleW(null());

            let font_title = make_font(
                "Segoe UI",
                -21,
                FW_BOLD,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
            );
            let font_ui = make_font(
                "Segoe UI",
                -13,
                FW_NORMAL,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
            );
            let font_bold = make_font(
                "Segoe UI",
                -12,
                FW_SEMIBOLD,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
            );
            let font_mono = make_font("Consolas", -13, FW_NORMAL, (FIXED_PITCH | FF_MODERN) as u32);

            let brush_bg = CreateSolidBrush(COL_BG);
            let brush_card = CreateSolidBrush(COL_CARD);
            let brush_results = CreateSolidBrush(COL_RESULTS);
            let pen_border = CreatePen(PS_SOLID, 1, COL_BORDER);

            let lbl_class = create_ctrl(
                "STATIC",
                "Class:",
                WS_CHILD | WS_VISIBLE,
                hwnd,
                0,
                inst,
                font_ui,
            );
            let combo_class = create_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
                hwnd,
                ID_COMBO_CLASS,
                inst,
                font_ui,
            );
            let chk_tp = create_ctrl(
                "BUTTON",
                "Third-party only",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                hwnd,
                ID_CHK_THIRD_PARTY,
                inst,
                font_ui,
            );

            let btn_scan = create_ctrl(
                "BUTTON",
                "Scan Drivers",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_SCAN,
                inst,
                font_bold,
            );
            let btn_updates = create_ctrl(
                "BUTTON",
                "Check Updates",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_CHECK_UPDATES,
                inst,
                font_bold,
            );
            let btn_install_updates = create_ctrl(
                "BUTTON",
                "Install Updates",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_INSTALL_UPDATES,
                inst,
                font_bold,
            );
            let btn_audit = create_ctrl(
                "BUTTON",
                "Health Audit",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_AUDIT,
                inst,
                font_bold,
            );
            let btn_sysinfo = create_ctrl(
                "BUTTON",
                "SysInfo",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_SYSINFO,
                inst,
                font_bold,
            );
            let btn_boost = create_ctrl(
                "BUTTON",
                "Game Boost",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_BOOST,
                inst,
                font_bold,
            );

            let btn_fix_audio = create_ctrl(
                "BUTTON",
                "Fix Audio",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_FIX_AUDIO,
                inst,
                font_bold,
            );
            let btn_fix_net = create_ctrl(
                "BUTTON",
                "Fix Net",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_FIX_NET,
                inst,
                font_bold,
            );
            let btn_fix_display = create_ctrl(
                "BUTTON",
                "Fix Display",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_FIX_DISPLAY,
                inst,
                font_bold,
            );
            let btn_fix_devices = create_ctrl(
                "BUTTON",
                "Fix Devices",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_FIX_DEVICES,
                inst,
                font_bold,
            );
            let btn_fix_ghost = create_ctrl(
                "BUTTON",
                "Ghost Devices",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_FIX_GHOST,
                inst,
                font_bold,
            );

            let lbl_folder = create_ctrl(
                "STATIC",
                "Folder:",
                WS_CHILD | WS_VISIBLE,
                hwnd,
                0,
                inst,
                font_ui,
            );
            let edit_backup = create_ctrl(
                "EDIT",
                "",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
                hwnd,
                ID_EDIT_BACKUP_DIR,
                inst,
                font_ui,
            );
            let btn_browse = create_ctrl(
                "BUTTON",
                "Browse",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_BROWSE,
                inst,
                font_bold,
            );
            let btn_backup = create_ctrl(
                "BUTTON",
                "Backup Drivers",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_BACKUP,
                inst,
                font_bold,
            );
            let btn_verify = create_ctrl(
                "BUTTON",
                "Verify Backup",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_VERIFY,
                inst,
                font_bold,
            );
            let btn_restore = create_ctrl(
                "BUTTON",
                "Restore",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_RESTORE,
                inst,
                font_bold,
            );

            let btn_export = create_ctrl(
                "BUTTON",
                "Export CSV",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                hwnd,
                ID_BTN_EXPORT,
                inst,
                font_bold,
            );

            let edit_output = create_ctrl(
                "EDIT",
                "Ready. Click 'Scan Drivers', 'Check Updates', 'Health Audit', or a Rescue tool to begin.",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | (ES_MULTILINE | ES_READONLY) as u32,
                hwnd,
                ID_EDIT_OUTPUT,
                inst,
                font_mono,
            );

            let tooltip_hwnd = CreateWindowExW(
                0,
                TOOLTIPS_CLASSW,
                null(),
                TTS_ALWAYSTIP,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                hwnd,
                null_mut(),
                inst,
                null(),
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_scan,
                "Enumerate installed drivers & PnP device status",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_updates,
                "Query Windows Update Driver catalog",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_install_updates,
                "Download & install offered Windows Update driver updates",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_audit,
                "Audit problem codes, signing & >3-year-old drivers",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_sysinfo,
                "Show CPU, RAM, OS build, GPU, Disks & power plan",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_boost,
                "Toggle High-Performance / Balanced power plan",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_fix_audio,
                "Check audio endpoints & restart audio services",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_fix_net,
                "Flush DNS cache & report active network status",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_fix_display,
                "Enumerate display adapters, resolution & refresh rate",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_fix_devices,
                "Rescan PnP devices & report error codes",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_fix_ghost,
                "List disconnected/ghost PnP devices",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_backup,
                "Export INF/DriverStore packages + SHA-256 manifest",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_verify,
                "Verify backup-manifest.json integrity",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_restore,
                "Install offline/backed-up .inf drivers via pnputil",
            );
            add_tooltip(
                tooltip_hwnd,
                hwnd,
                btn_export,
                "Export filtered driver list as CSV into the Folder field",
            );

            let test_mode = state::is_test_mode();
            let initial_state = state::load_state();

            populate_class_combo(combo_class, &[], &initial_state.last_class_filter);
            if initial_state.third_party_only {
                SendMessageW(chk_tp, BM_SETCHECK, BST_CHECKED as WPARAM, 0);
            } else {
                SendMessageW(chk_tp, BM_SETCHECK, BST_UNCHECKED as WPARAM, 0);
            }
            if !initial_state.last_backup_dir.is_empty() {
                set_window_text(edit_backup, &initial_state.last_backup_dir);
            }

            let mut ui = Box::new(AppUi {
                hwnd_main: hwnd,
                hwnd_lbl_class: lbl_class,
                hwnd_combo_class: combo_class,
                hwnd_chk_third_party: chk_tp,
                hwnd_btn_scan: btn_scan,
                hwnd_btn_updates: btn_updates,
                hwnd_btn_install_updates: btn_install_updates,
                hwnd_btn_audit: btn_audit,
                hwnd_btn_sysinfo: btn_sysinfo,
                hwnd_btn_boost: btn_boost,
                hwnd_btn_fix_audio: btn_fix_audio,
                hwnd_btn_fix_net: btn_fix_net,
                hwnd_btn_fix_devices: btn_fix_devices,
                hwnd_btn_fix_ghost: btn_fix_ghost,
                hwnd_btn_fix_display: btn_fix_display,
                hwnd_lbl_folder: lbl_folder,
                hwnd_edit_backup: edit_backup,
                hwnd_btn_browse: btn_browse,
                hwnd_btn_backup: btn_backup,
                hwnd_btn_verify: btn_verify,
                hwnd_btn_restore: btn_restore,
                hwnd_btn_export: btn_export,
                hwnd_edit_output: edit_output,
                font_title,
                font_ui,
                font_bold,
                font_mono,
                brush_bg,
                brush_card,
                brush_results,
                pen_border,
                card_top: CardRect::zero(),
                card_rescue: CardRect::zero(),
                card_backup: CardRect::zero(),
                card_results: CardRect::zero(),
                cached_drivers: Vec::new(),
                status_pill: "Ready".to_string(),
                status_color: COL_PILL_OK,
                boost_high_active: false,
                busy: false,
                test_mode,
            });

            let mut rect: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rect);
            layout_controls(&mut ui, rect.right - rect.left, rect.bottom - rect.top);
            APP_PTR = Box::into_raw(ui);
            0
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = 760;
            mmi.ptMinTrackSize.y = 520;
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            if !APP_PTR.is_null() {
                paint_window(&*APP_PTR, hwnd);
            }
            0
        }
        WM_SIZE => {
            if !APP_PTR.is_null() {
                let width = (lparam & 0xFFFF) as i32;
                let height = ((lparam >> 16) & 0xFFFF) as i32;
                layout_controls(&mut *APP_PTR, width, height);
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_DRAWITEM => {
            if !APP_PTR.is_null() && lparam != 0 {
                let dis = &*(lparam as *const DRAWITEMSTRUCT);
                draw_owner_button(&*APP_PTR, dis);
                return 1;
            }
            0
        }
        WM_CTLCOLORSTATIC => {
            if !APP_PTR.is_null() {
                let ui = &*APP_PTR;
                let hdc = wparam as HDC;
                let ctrl = lparam as HWND;
                if ctrl == ui.hwnd_edit_output {
                    SetTextColor(hdc, COL_TEXT);
                    SetBkColor(hdc, COL_RESULTS);
                    return ui.brush_results as LRESULT;
                }
                SetTextColor(hdc, COL_TEXT);
                SetBkColor(hdc, COL_CARD);
                return ui.brush_card as LRESULT;
            }
            0
        }
        WM_CTLCOLOREDIT => {
            if !APP_PTR.is_null() {
                let ui = &*APP_PTR;
                let hdc = wparam as HDC;
                let ctrl = lparam as HWND;
                if ctrl == ui.hwnd_edit_output {
                    SetTextColor(hdc, COL_TEXT);
                    SetBkColor(hdc, COL_RESULTS);
                    return ui.brush_results as LRESULT;
                }
                SetTextColor(hdc, COL_TEXT);
                SetBkColor(hdc, COL_RESULTS);
                return ui.brush_results as LRESULT;
            }
            0
        }
        WM_CTLCOLORLISTBOX => {
            if !APP_PTR.is_null() {
                let ui = &*APP_PTR;
                let hdc = wparam as HDC;
                SetTextColor(hdc, COL_TEXT);
                SetBkColor(hdc, COL_CARD);
                return ui.brush_card as LRESULT;
            }
            0
        }
        WM_APP_TASK_DONE => {
            if !APP_PTR.is_null() && lparam != 0 {
                let payload = Box::from_raw(lparam as *mut TaskPayload);
                handle_task_done(&mut *APP_PTR, *payload);
            }
            0
        }
        WM_COMMAND => {
            if !APP_PTR.is_null() {
                let ui = &mut *APP_PTR;
                let ctrl_id = (wparam & 0xFFFF) as i32;
                let notify = ((wparam >> 16) & 0xFFFF) as u32;
                match (ctrl_id, notify) {
                    (ID_BTN_SCAN, BN_CLICKED) => {
                        spawn_task(ui, "Scanning Drivers...", || {
                            TaskPayload::Scan(platform::enumerate_drivers())
                        });
                    }
                    (ID_BTN_CHECK_UPDATES, BN_CLICKED) => {
                        spawn_task(ui, "Checking Updates...", || {
                            TaskPayload::CheckUpdates(platform::check_driver_updates())
                        });
                    }
                    (ID_BTN_INSTALL_UPDATES, BN_CLICKED) => {
                        spawn_task(ui, "Installing Driver Updates...", || {
                            TaskPayload::InstallUpdates(platform::install_driver_updates(
                                None, true, false,
                            ))
                        });
                    }
                    (ID_BTN_EXPORT, BN_CLICKED) => {
                        let folder = get_window_text(ui.hwnd_edit_backup).trim().to_string();
                        if folder.is_empty() {
                            show_message(
                                ui.hwnd_main,
                                "drvscan - Missing Folder",
                                "Enter or select a destination folder in the Folder field first.",
                                MB_OK | MB_ICONINFORMATION,
                            );
                        } else {
                            let tp_only = is_third_party_checked(ui.hwnd_chk_third_party);
                            let class_filter = selected_class_filter(ui.hwnd_combo_class);
                            let cached = ui.cached_drivers.clone();
                            spawn_task(ui, "Exporting Driver List...", move || {
                                let drivers = if cached.is_empty() {
                                    match platform::enumerate_drivers() {
                                        Ok(d) => d,
                                        Err(e) => return TaskPayload::Export(Err(e)),
                                    }
                                } else {
                                    cached
                                };
                                let filtered = core::filter_drivers(
                                    &drivers,
                                    class_filter.as_deref(),
                                    tp_only,
                                );
                                let body = match core::format_driver_export(&filtered, "csv") {
                                    Ok(s) => s,
                                    Err(e) => return TaskPayload::Export(Err(e)),
                                };
                                let path = PathBuf::from(&folder).join("drivers-export.csv");
                                if let Some(parent) = path.parent() {
                                    if let Err(e) = std::fs::create_dir_all(parent) {
                                        return TaskPayload::Export(Err(format!(
                                            "Failed to create export folder: {e}"
                                        )));
                                    }
                                }
                                match std::fs::write(&path, body.as_bytes()) {
                                    Ok(()) => TaskPayload::Export(Ok((
                                        filtered.len(),
                                        path.display().to_string(),
                                    ))),
                                    Err(e) => TaskPayload::Export(Err(format!(
                                        "Failed to write '{}': {e}",
                                        path.display()
                                    ))),
                                }
                            });
                        }
                    }
                    (ID_BTN_AUDIT, BN_CLICKED) => {
                        if ui.cached_drivers.is_empty() {
                            spawn_task(ui, "Auditing Drivers...", || {
                                TaskPayload::Audit(platform::enumerate_drivers())
                            });
                        } else {
                            let cached = ui.cached_drivers.clone();
                            handle_task_done(ui, TaskPayload::Audit(Ok(cached)));
                        }
                    }
                    (ID_BTN_SYSINFO, BN_CLICKED) => {
                        spawn_task(ui, "Collecting SysInfo...", || {
                            TaskPayload::SysInfo(platform::collect_system_summary())
                        });
                    }
                    (ID_BTN_BOOST, BN_CLICKED) => {
                        let mode = if ui.boost_high_active {
                            "balanced"
                        } else {
                            "high-perf"
                        };
                        spawn_task(ui, "Switching Power Plan...", move || {
                            TaskPayload::Boost(platform::set_power_plan(mode))
                        });
                    }
                    (ID_BTN_FIX_AUDIO, BN_CLICKED) => {
                        spawn_task(ui, "Fixing Audio...", || {
                            TaskPayload::Fix(platform::run_fix("audio"))
                        });
                    }
                    (ID_BTN_FIX_NET, BN_CLICKED) => {
                        spawn_task(ui, "Checking Network...", || {
                            TaskPayload::Fix(platform::run_fix("network"))
                        });
                    }
                    (ID_BTN_FIX_DISPLAY, BN_CLICKED) => {
                        spawn_task(ui, "Checking Display...", || {
                            TaskPayload::Fix(platform::run_fix("display"))
                        });
                    }
                    (ID_BTN_FIX_DEVICES, BN_CLICKED) => {
                        spawn_task(ui, "Scanning Devices...", || {
                            TaskPayload::Fix(platform::run_fix("devices"))
                        });
                    }
                    (ID_BTN_FIX_GHOST, BN_CLICKED) => {
                        spawn_task(ui, "Finding Ghost Devices...", || {
                            TaskPayload::Fix(platform::run_fix("ghost"))
                        });
                    }
                    (ID_BTN_BROWSE, BN_CLICKED) => handle_browse(ui),
                    (ID_BTN_BACKUP, BN_CLICKED) => {
                        let folder = get_window_text(ui.hwnd_edit_backup).trim().to_string();
                        if folder.is_empty() {
                            show_message(
                                ui.hwnd_main,
                                "drvscan - Missing Folder",
                                "Please select or enter a backup destination folder first.",
                                MB_OK | MB_ICONINFORMATION,
                            );
                        } else {
                            let tp_only = is_third_party_checked(ui.hwnd_chk_third_party);
                            let cached = ui.cached_drivers.clone();
                            spawn_task(ui, "Backing Up Drivers...", move || {
                                let drivers = if cached.is_empty() {
                                    match platform::enumerate_drivers() {
                                        Ok(d) => d,
                                        Err(e) => return TaskPayload::Backup(Err(e)),
                                    }
                                } else {
                                    cached
                                };
                                let sys = platform::collect_system_summary();
                                let win_dir = platform::windows_directory();
                                let out_dir = PathBuf::from(&folder);
                                let res = core::backup_drivers(
                                    &drivers, &sys, &out_dir, tp_only, &win_dir,
                                )
                                .map(|m| (m, folder));
                                TaskPayload::Backup(res)
                            });
                        }
                    }
                    (ID_BTN_VERIFY, BN_CLICKED) => {
                        let folder = get_window_text(ui.hwnd_edit_backup).trim().to_string();
                        if folder.is_empty() {
                            show_message(
                                ui.hwnd_main,
                                "drvscan - Missing Folder",
                                "Please select or enter a backup folder containing backup-manifest.json.",
                                MB_OK | MB_ICONINFORMATION,
                            );
                        } else {
                            spawn_task(ui, "Verifying Backup...", move || {
                                TaskPayload::Verify(core::verify_backup_dir(&PathBuf::from(
                                    &folder,
                                )))
                            });
                        }
                    }
                    (ID_BTN_RESTORE, BN_CLICKED) => {
                        let folder = get_window_text(ui.hwnd_edit_backup).trim().to_string();
                        if folder.is_empty() {
                            show_message(
                                ui.hwnd_main,
                                "drvscan - Missing Folder",
                                "Please select or enter a folder containing driver .inf packages.",
                                MB_OK | MB_ICONINFORMATION,
                            );
                        } else {
                            spawn_task(ui, "Restoring Drivers...", move || {
                                TaskPayload::Restore(platform::restore_drivers(&PathBuf::from(
                                    &folder,
                                )))
                            });
                        }
                    }
                    (ID_COMBO_CLASS, _) | (ID_CHK_THIRD_PARTY, BN_CLICKED)
                        if !ui.cached_drivers.is_empty() =>
                    {
                        let cls = selected_class_filter(ui.hwnd_combo_class);
                        let tp_only = is_third_party_checked(ui.hwnd_chk_third_party);
                        let filtered =
                            core::filter_drivers(&ui.cached_drivers, cls.as_deref(), tp_only);
                        set_window_text(
                            ui.hwnd_edit_output,
                            &core::format_drivers_table(&filtered),
                        );
                        set_status_pill(
                            ui,
                            &format!("Filtered: {} drivers", filtered.len()),
                            COL_PILL_OK,
                        );
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            if !APP_PTR.is_null() {
                persist_ui_state(&*APP_PTR, None, None, None);
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            if !APP_PTR.is_null() {
                let ui = Box::from_raw(APP_PTR);
                APP_PTR = null_mut();
                for f in [ui.font_title, ui.font_ui, ui.font_bold, ui.font_mono] {
                    if !f.is_null() {
                        DeleteObject(f as _);
                    }
                }
                for b in [ui.brush_bg, ui.brush_card, ui.brush_results] {
                    if !b.is_null() {
                        DeleteObject(b as _);
                    }
                }
                if !ui.pen_border.is_null() {
                    DeleteObject(ui.pen_border as _);
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    let test_mode = state::is_test_mode();

    unsafe {
        let _ = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_WIN95_CLASSES | ICC_BAR_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let inst = GetModuleHandleW(null());
        let class_name = to_wide("DrvScanMainWindow");
        let title = to_wide("drvscan - Driver Inventory, Audit, Rescue & Backup");

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: inst,
            hIcon: LoadIconW(null_mut(), IDI_APPLICATION),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: CreateSolidBrush(COL_BG),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: null_mut(),
        };

        if RegisterClassExW(&wc) == 0 {
            let err = GetLastError();
            CoUninitialize();
            std::process::exit(err as i32);
        }

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            980,
            680,
            null_mut(),
            null_mut(),
            inst,
            null(),
        );

        if hwnd.is_null() {
            let err = GetLastError();
            CoUninitialize();
            std::process::exit(err as i32);
        }

        ShowWindow(hwnd, SW_SHOW);
        let mut msg: MSG = std::mem::zeroed();

        if test_mode {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }

        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        CoUninitialize();
    }
}
