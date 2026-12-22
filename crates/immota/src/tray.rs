use immota_core::{db, os};

fn is_active() -> bool {
    db::open().map(|c| db::is_enabled(&c, "gate")).unwrap_or(true)
}

fn set_active(active: bool) {
    if let Ok(conn) = db::open() {
        let en = if active { 1 } else { 0 };
        let _ = conn.execute("UPDATE modules SET enabled = ?1 WHERE id = 'gate'", [en]);
        let fb = db::get_config(&conn, "gate", "fallback", "auto");
        os::set_system_dns(active, &fb);
    }
}

fn open_dashboard() {
    #[cfg(target_os = "linux")]
    let _ = os::cmd("xdg-open").arg("http://127.0.0.1:8085").spawn();
    #[cfg(target_os = "macos")]
    let _ = os::cmd("open").arg("http://127.0.0.1:8085").spawn();
    #[cfg(target_os = "windows")]
    unsafe { extern "system" { fn ShellExecuteW(hwnd: *mut core::ffi::c_void, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize; } let op: Vec<u16> = "open\0".encode_utf16().collect(); let url: Vec<u16> = "http://localhost:8085\0".encode_utf16().collect(); ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), url.as_ptr(), std::ptr::null(), std::ptr::null(), 1); }
}

pub fn shield_pixels(active: bool, size: usize, bgra_order: bool) -> Vec<u8> {
    // Teal shield with a check when active, amber with pause bars when paused.
    let (top, bottom): ([f32; 3], [f32; 3]) = if active {
        ([45.0, 212.0, 191.0], [13.0, 118.0, 110.0])
    } else {
        ([251.0, 191.0, 36.0], [217.0, 119.0, 6.0])
    };

    // Distance from point p to the line segment a-b, in unit coordinates.
    fn seg(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
        (p.0 - a.0 - t * dx).hypot(p.1 - a.1 - t * dy)
    }
    let in_shield = |x: f32, y: f32| -> bool {
        if !(0.04..=0.97).contains(&y) { return false; }
        let half = if y < 0.20 {
            0.44 * ((y - 0.04) / 0.16).min(1.0) * 0.75 + 0.11
        } else if y < 0.50 {
            0.44
        } else {
            let t = (y - 0.50) / 0.47;
            0.44 * (1.0 - t * t).max(0.0).sqrt()
        };
        (x - 0.5).abs() <= half
    };
    let in_glyph = |x: f32, y: f32| -> bool {
        let p = (x, y);
        if active {
            seg(p, (0.30, 0.49), (0.44, 0.63)).min(seg(p, (0.44, 0.63), (0.71, 0.34))) <= 0.065
        } else {
            seg(p, (0.39, 0.34), (0.39, 0.62)).min(seg(p, (0.61, 0.34), (0.61, 0.62))) <= 0.065
        }
    };

    const SS: usize = 4; // supersampling per axis, for smooth edges
    let mut buf = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let (mut inside, mut glyph) = (0u32, 0u32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let u = (x as f32 + (sx as f32 + 0.5) / SS as f32) / size as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) / SS as f32) / size as f32;
                    if in_shield(u, v) {
                        inside += 1;
                        if in_glyph(u, v) { glyph += 1; }
                    }
                }
            }
            if inside == 0 { continue; }
            let t = y as f32 / size as f32;
            let w = glyph as f32 / inside as f32;
            let mix = |i: usize| {
                let base = top[i] + (bottom[i] - top[i]) * t;
                (base + (255.0 - base) * w).round() as u8
            };
            let (r, g, b) = (mix(0), mix(1), mix(2));
            let a = (inside * 255 / (SS * SS) as u32) as u8;
            let px = if bgra_order { [b, g, r, a] } else { [a, r, g, b] };
            buf[(y * size + x) * 4..][..4].copy_from_slice(&px);
        }
    }
    buf
}

#[cfg(target_os = "linux")]
pub fn run_tray() {
    use ksni::{self, TrayMethods};

    struct ImmotaTray;
    impl ksni::Tray for ImmotaTray {
        fn id(&self) -> String { "immota-tray".into() }
        fn title(&self) -> String { "Immota Security".into() }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let act = is_active();
            [22, 32, 64]
                .into_iter()
                .map(|n| ksni::Icon {
                    width: n,
                    height: n,
                    data: shield_pixels(act, n as usize, false),
                })
                .collect()
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::*;
            let act = is_active();
            vec![
                StandardItem {
                    label: if act { "Pause Protection".into() } else { "Resume Protection".into() },
                    activate: Box::new(move |_| set_active(!act)),
                    ..Default::default()
                }.into(),
                StandardItem {
                    label: "Open Dashboard".into(),
                    activate: Box::new(|_| open_dashboard()),
                    ..Default::default()
                }.into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Quit Tray".into(),
                    activate: Box::new(|_| std::process::exit(0)),
                    ..Default::default()
                }.into(),
            ]
        }
    }

    if let Ok(rt) = tokio::runtime::Runtime::new() {
        rt.block_on(async {
            let _handle = ImmotaTray.spawn().await;
            loop { tokio::time::sleep(std::time::Duration::from_secs(60)).await; }
        });
    }
}

#[cfg(target_os = "macos")]
pub fn run_tray() {
    loop { std::thread::sleep(std::time::Duration::from_secs(60)); }
}

#[cfg(target_os = "windows")]
pub fn run_tray() {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, PostQuitMessage,
        SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON, MF_STRING, MSG,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_COMMAND, WM_DESTROY, WM_RBUTTONUP, WM_USER,
    };

    #[repr(C)]
    #[allow(non_snake_case)]
    struct WndClassW {
        style: u32,
        lpfnWndProc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
        cbClsExtra: i32,
        cbWndExtra: i32,
        hInstance: *mut core::ffi::c_void,
        hIcon: HICON,
        hCursor: *mut core::ffi::c_void,
        hbrBackground: *mut core::ffi::c_void,
        lpszMenuName: *const u16,
        lpszClassName: *const u16,
    }

    extern "system" {
        fn RegisterClassW(lpWndClass: *const WndClassW) -> u16;
    }

    const WM_TRAY: u32 = WM_USER + 1;
    const CMD_TOGGLE: usize = 1001;
    const CMD_DASH: usize = 1002;
    const CMD_QUIT: usize = 1003;

    unsafe fn make_shield_icon(hinst: *mut core::ffi::c_void, active: bool) -> HICON {
        let mut bgra = shield_pixels(active, 32, true);
        let and_mask = vec![0u8; (32 * 32) / 8];
        CreateIcon(hinst, 32, 32, 1, 32, and_mask.as_ptr(), bgra.as_mut_ptr())
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_TRAY => {
                if (lp as u32) == 0x0202 { open_dashboard(); } else if (lp as u32) == WM_RBUTTONUP {
                    let menu = CreatePopupMenu();
                    let act = is_active();
                    let lbl: Vec<u16> = if act { "Pause Protection\0" } else { "Resume Protection\0" }.encode_utf16().collect();
                    let dash: Vec<u16> = "Dashboard\0".encode_utf16().collect();
                    let quit: Vec<u16> = "Quit Tray\0".encode_utf16().collect();
                    AppendMenuW(menu, MF_STRING, CMD_TOGGLE, lbl.as_ptr());
                    AppendMenuW(menu, MF_STRING, CMD_DASH, dash.as_ptr());
                    AppendMenuW(menu, MF_STRING, CMD_QUIT, quit.as_ptr());
                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, std::ptr::null());
                    DestroyMenu(menu);
                }
                0
            }
            WM_COMMAND => {
                match wp & 0xffff {
                    CMD_TOGGLE => {
                        let next = !is_active();
                        set_active(next);
                        let hinst = GetModuleHandleW(std::ptr::null());
                        let icon = make_shield_icon(hinst, next);
                        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                        nid.hWnd = hwnd;
                        nid.uID = 1;
                        nid.uFlags = NIF_ICON;
                        nid.hIcon = icon;
                        Shell_NotifyIconW(NIM_MODIFY, &nid);
                        if !icon.is_null() { DestroyIcon(icon); }
                    }
                    CMD_DASH => open_dashboard(),
                    CMD_QUIT => {
                        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                        nid.hWnd = hwnd;
                        nid.uID = 1;
                        Shell_NotifyIconW(NIM_DELETE, &nid);
                        PostQuitMessage(0);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => { PostQuitMessage(0); 0 }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls: Vec<u16> = "ImmotaTrayWnd\0".encode_utf16().collect();
        let wc = WndClassW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls.as_ptr(),
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null());
        let icon = make_shield_icon(hinst, is_active());
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = icon;
        let tip: Vec<u16> = "Immota Host Security\0".encode_utf16().collect();
        nid.szTip[..tip.len()].copy_from_slice(&tip);
        Shell_NotifyIconW(NIM_ADD, &nid);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !icon.is_null() { DestroyIcon(icon); }
    }
}