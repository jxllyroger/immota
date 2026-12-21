use immota_core::{db, os};
use std::process::Command;

pub fn is_daemon_active() -> bool {
    std::net::TcpStream::connect_timeout(
        &"127.0.0.1:8085".parse().unwrap(),
        std::time::Duration::from_millis(150),
    ).is_ok()
}

pub fn toggle_daemon(active: bool) {
    #[cfg(target_os = "linux")]
    {
        let act = if active { "stop" } else { "start" };
        let _ = os::cmd("systemctl").args(["--user", act, "immota.service"]).status();
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let plist = format!("{}/Library/LaunchAgents/com.immotatech.immota.plist", home);
        let act = if active { "unload" } else { "load" };
        let _ = os::cmd("launchctl").args([act, "-w", &plist]).status();
    }
    #[cfg(target_os = "windows")]
    {
        let arg = if active { "/End" } else { "/Run" };
        let _ = os::cmd("schtasks").args([arg, "/TN", r"Immota\immota"]).status();
    }
    let fb = db::open().map(|c| db::get_config(&c, "gate", "fallback", "auto")).unwrap_or_else(|_| "auto".into());
    os::set_system_dns(!active, &fb);
}

pub fn open_ui() {
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg("http://127.0.0.1:8085").spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg("http://127.0.0.1:8085").spawn();
    #[cfg(target_os = "windows")]
    let _ = os::cmd("cmd").args(["/C", "start", "http://127.0.0.1:8085"]).spawn();
}

pub fn shield_pixels(active: bool, size: usize, bgra_order: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(size * size * 4);
    let accent = if active { [37u8, 99, 235] } else { [220u8, 38, 38] };
    let core = [24u8, 24, 27];
    for y in 0..size {
        for x in 0..size {
            let fx = (x as f32 + 0.5) / size as f32;
            let fy = (y as f32 + 0.5) / size as f32;
            let dx = (fx - 0.5).abs();
            let side = if fy < 0.52 { 0.40 } else { 0.40 * (1.0 - ((fy - 0.52) / 0.40).powi(2)).max(0.0) };
            let outer = fy >= 0.08 + dx * 0.14 && fy <= 0.92 && dx <= side;
            let iside = if fy < 0.52 { 0.31 } else { 0.31 * (1.0 - ((fy - 0.52) / 0.33).powi(2)).max(0.0) };
            let inner = fy >= 0.15 + dx * 0.14 && fy <= 0.85 && dx <= iside;
            let glyph = if active {
                let gx = fx - 0.42;
                gx >= 0.0 && gx <= 0.22 && (fy - 0.50).abs() <= (0.22 - gx) * 0.72
            } else {
                (0.35..=0.65).contains(&fy) && ((0.38..=0.45).contains(&fx) || (0.55..=0.62).contains(&fx))
            };
            let (a, r, g, b) = if glyph || (outer && !inner) { (255, accent[0], accent[1], accent[2]) }
                              else if inner { (245, core[0], core[1], core[2]) }
                              else if bgra_order { (255, 24, 24, 27) }
                              else { (0, 0, 0, 0) };
            if bgra_order { buf.extend_from_slice(&[b, g, r, a]); }
            else { buf.extend_from_slice(&[a, r, g, b]); }
        }
    }
    buf
}

#[cfg(target_os = "linux")]
struct LinuxTray { active: bool }

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
    fn id(&self) -> String { "immota-tray".into() }
    fn title(&self) -> String { if self.active { "Immota (Active)".into() } else { "Immota (Paused)".into() } }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon { width: 32, height: 32, data: shield_pixels(self.active, 32, false) }]
    }
    fn activate(&mut self, _x: i32, _y: i32) { open_ui(); }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        vec![
            StandardItem {
                label: if self.active { "Pause Protection".into() } else { "Resume Protection".into() },
                activate: Box::new(|this: &mut Self| { toggle_daemon(this.active); this.active = !this.active; }),
                ..Default::default()
            }.into(),
            StandardItem { label: "Dashboard".into(), activate: Box::new(|_| open_ui()), ..Default::default() }.into(),
            MenuItem::Separator,
            StandardItem { label: "Quit Tray".into(), activate: Box::new(|_| std::process::exit(0)), ..Default::default() }.into(),
        ]
    }
}

#[cfg(target_os = "linux")]
fn run_x11_tray() {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::*;
    use x11rb::wrapper::ConnectionExt as _;
    let Ok((conn, screen_num)) = x11rb::connect(None) else { return }; let conn = std::sync::Arc::new(conn);
    let (root, root_depth, root_visual, screen_h) = { let sc = &conn.setup().roots[screen_num]; (sc.root, sc.root_depth, sc.root_visual, sc.height_in_pixels) };
    let Some(sel_atom) = conn.intern_atom(false, format!("_NET_SYSTEM_TRAY_S{}", screen_num).as_bytes()).ok().and_then(|c| c.reply().ok()) else { return };
    let Some(mgr) = conn.get_selection_owner(sel_atom.atom).ok().and_then(|c| c.reply().ok()) else { return };
    if mgr.owner == x11rb::NONE { return; }
    let Some(op_atom) = conn.intern_atom(false, b"_NET_SYSTEM_TRAY_OPCODE").ok().and_then(|c| c.reply().ok()) else { return };
    let Some(info_atom) = conn.intern_atom(false, b"_XEMBED_INFO").ok().and_then(|c| c.reply().ok()) else { return };
    let Ok(win) = conn.generate_id() else { return };
    let Ok(gc) = conn.generate_id() else { return };

    let _ = conn.create_window(
        root_depth, win, root, 0, 0, 24, 24, 0,
        WindowClass::INPUT_OUTPUT, root_visual,
        &CreateWindowAux::new()
            .background_pixmap(1u32)
            .event_mask(EventMask::EXPOSURE | EventMask::BUTTON_RELEASE | EventMask::STRUCTURE_NOTIFY),
    );
    let _ = conn.create_gc(gc, win, &CreateGCAux::new());
    let _ = conn.change_property32(PropMode::REPLACE, win, info_atom.atom, info_atom.atom, &[0, 1]);
    let ev = ClientMessageEvent::new(32, mgr.owner, op_atom.atom, [0, 0, win, 0, 0]);
    let _ = conn.send_event(false, mgr.owner, EventMask::NO_EVENT, ev);
    let _ = conn.flush();

    let draw = |active: bool| {
        let _ = conn.clear_area(false, win, 0, 0, 24, 24);
        let accent = if active { 0x2563eb } else { 0xdc2626 };
        let mut fg_pts = Vec::new();
        let mut bg_pts = Vec::new();
        for y in 0..24i16 {
            for x in 0..24i16 {
                let fx = (x as f32 + 0.5) / 24.0;
                let fy = (y as f32 + 0.5) / 24.0;
                let dx = (fx - 0.5).abs();
                let side = if fy < 0.52 { 0.40 } else { 0.40 * (1.0 - ((fy - 0.52) / 0.40).powi(2)).max(0.0) };
                let outer = fy >= 0.08 + dx * 0.14 && fy <= 0.92 && dx <= side;
                let iside = if fy < 0.52 { 0.29 } else { 0.29 * (1.0 - ((fy - 0.52) / 0.31).powi(2)).max(0.0) };
                let inner = fy >= 0.16 + dx * 0.14 && fy <= 0.84 && dx <= iside;
                let glyph = if active {
                    let gx = fx - 0.42;
                    gx >= 0.0 && gx <= 0.22 && (fy - 0.50).abs() <= (0.22 - gx) * 0.72
                } else {
                    (0.35..=0.65).contains(&fy) && ((0.38..=0.45).contains(&fx) || (0.55..=0.62).contains(&fx))
                };
                if glyph || (outer && !inner) { fg_pts.push(Point { x, y }); }
                else if inner { bg_pts.push(Point { x, y }); }
            }
        }
        let _ = conn.change_gc(gc, &ChangeGCAux::new().foreground(0x18181b));
        let _ = conn.poly_point(CoordMode::ORIGIN, win, gc, &bg_pts);
        let _ = conn.change_gc(gc, &ChangeGCAux::new().foreground(accent));
        let _ = conn.poly_point(CoordMode::ORIGIN, win, gc, &fg_pts);
        let _ = conn.flush();
    };

    let show_menu = |rx: i16, ry: i16| {
        let Ok(mwin) = conn.generate_id() else { return };
        let Ok(mgc) = conn.generate_id() else { return };
        let (mw, mh) = (156u16, 84u16);
        let mx = rx.saturating_sub(mw as i16).max(4);
        let my = (ry + 6).min(screen_h as i16 - mh as i16 - 4);
        let _ = conn.create_window(
            root_depth, mwin, root, mx, my, mw, mh, 1,
            WindowClass::INPUT_OUTPUT, root_visual,
            &CreateWindowAux::new()
                .background_pixel(0x181a1d)
                .border_pixel(0x363c46)
                .override_redirect(1u32)
                .event_mask(EventMask::EXPOSURE | EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE | EventMask::LEAVE_WINDOW),
        );
        let _ = conn.create_gc(mgc, mwin, &CreateGCAux::new().foreground(0xf2f2f0).background(0x181a1d));
        let _ = conn.map_window(mwin);
        let _ = conn.flush();
        let act = is_daemon_active();
        let items = [
            if act { b"Pause Protection ".as_slice() } else { b"Resume Protection".as_slice() },
            b"Dashboard        ".as_slice(),
            b"Quit Tray        ".as_slice(),
        ];
        let draw_menu = || {
            for (i, txt) in items.iter().enumerate() {
                let y = (i as i16) * 28 + 19;
                let _ = conn.image_text8(mwin, mgc, 12, y, txt);
            }
            let _ = conn.flush();
        };
        draw_menu();
        while let Ok(ev) = conn.wait_for_event() {
            match ev {
                x11rb::protocol::Event::Expose(e) if e.window == mwin => draw_menu(),
                x11rb::protocol::Event::ButtonRelease(b) if b.event == mwin => {
                    let idx = b.event_y / 28;
                    let _ = conn.destroy_window(mwin);
                    let _ = conn.flush();
                    if idx == 0 { toggle_daemon(act); draw(!act); }
                    else if idx == 1 { open_ui(); }
                    else if idx == 2 { std::process::exit(0); }
                    break;
                }
                x11rb::protocol::Event::LeaveNotify(l) if l.event == mwin => {
                    let _ = conn.destroy_window(mwin);
                    let _ = conn.flush();
                    break;
                }
                _ => {}
            }
        }
    };

    let conn_bg = std::sync::Arc::clone(&conn);
    let c2 = std::sync::Arc::clone(&conn_bg);
    std::thread::spawn(move || {
        let mut last = false;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let cur = is_daemon_active();
            if cur != last {
                last = cur;
                let ev = ExposeEvent { response_type: EXPOSE_EVENT, sequence: 0, window: win, x: 0, y: 0, width: 24, height: 24, count: 0 };
                let _ = c2.send_event(false, win, EventMask::EXPOSURE, ev);
                let _ = c2.flush();
            }
        }
    });
    let conn = conn_bg;
    while let Ok(event) = conn.wait_for_event() {
        match event {
            x11rb::protocol::Event::Expose(_) | x11rb::protocol::Event::MapNotify(_) => draw(is_daemon_active()),
            x11rb::protocol::Event::ButtonRelease(b) => {
                if b.detail == 1 { open_ui(); }
                else if b.detail == 3 { show_menu(b.root_x, b.root_y); }
            }
            _ => {}
        }
    }
}

#[cfg(target_os = "windows")]
pub fn run_tray() {
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if msg == WM_USER + 1 {
            let ev = (lp & 0xFFFF) as u32;
            if ev == WM_LBUTTONUP { open_ui(); }
            else if ev == WM_RBUTTONUP {
                let hmenu = CreatePopupMenu();
                let act = is_daemon_active();
                let lbl: Vec<u16> = if act { "Pause Protection " } else { "Resume Protection " }.encode_utf16().collect();
                let ui_lbl: Vec<u16> = "Dashboard ".encode_utf16().collect();
                let q_lbl: Vec<u16> = "Quit Tray ".encode_utf16().collect();
                AppendMenuW(hmenu, MF_STRING, 1, lbl.as_ptr());
                AppendMenuW(hmenu, MF_STRING, 2, ui_lbl.as_ptr());
                AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
                AppendMenuW(hmenu, MF_STRING, 3, q_lbl.as_ptr());
                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                let cmd = TrackPopupMenu(hmenu, TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, std::ptr::null());
                DestroyMenu(hmenu);
                if cmd == 1 { toggle_daemon(act); }
                else if cmd == 2 { open_ui(); }
                else if cmd == 3 { PostQuitMessage(0); }
            }
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls: Vec<u16> = "ImmotaTrayWnd ".encode_utf16().collect();
        let wc = WNDCLASSW { lpfnWndProc: Some(wnd_proc), hInstance: hinst, lpszClassName: cls.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), 0, 0, 0, 0, 0, HWND_MESSAGE, std::ptr::null_mut(), hinst, std::ptr::null());
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_USER + 1;
        nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_SHIELD);
        for (i, c) in "Immota Control Plane".encode_utf16().enumerate() { nid.szTip[i] = c; }
        Shell_NotifyIconW(NIM_ADD, &nid);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

#[cfg(target_os = "linux")]
pub fn run_tray() {
    std::thread::spawn(run_x11_tray);
    let service = ksni::TrayService::new(LinuxTray { active: is_daemon_active() });
    let handle = service.handle();
    service.spawn();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let now = is_daemon_active();
        handle.update(move |t| t.active = now);
    }
}

#[cfg(target_os = "macos")]
pub fn run_tray() {
    loop { std::thread::sleep(std::time::Duration::from_secs(60)); }
}
