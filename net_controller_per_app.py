import csv
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from tkinter import filedialog, messagebox
import customtkinter as ctk
from PIL import Image, ImageDraw, ImageTk
import psutil
import pystray

IS_WINDOWS = sys.platform.startswith("win")
IS_MACOS = sys.platform == "darwin"

if IS_WINDOWS:
    from ctypes import wintypes
    import pydivert
else:
    wintypes = None
    pydivert = None


def get_app_dir():
    """تحديد مسار حفظ البيانات بشكل متوافق مع Windows و macOS"""
    if IS_MACOS:
        mac_data_dir = os.path.join(
            os.path.expanduser("~"), "Library", "Application Support", "NetLimiterPro"
        )
        os.makedirs(mac_data_dir, exist_ok=True)
        return mac_data_dir

    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(sys.executable)
        if "program files" in exe_dir.lower():
            user_data_dir = os.path.join(
                os.environ.get("APPDATA", os.path.expanduser("~")), "NetLimiterPro"
            )
            os.makedirs(user_data_dir, exist_ok=True)
            return user_data_dir
        return exe_dir
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = get_app_dir()
RULES_FILE = os.path.join(APP_DIR, "net_rules.json")
TASK_NAME = "NetLimiterPro_AutoStart"
MAC_PLIST_ID = "com.netlimiterpro.agent"

WINDOWS_UPDATE_BG_EXES = [
    "svchost.exe",
    "UsoClient.exe",
    "TiWorker.exe",
    "MoUsoCoreWorker.exe",
    "MusNotification.exe",
    "backgroundTaskHost.exe",
    "RuntimeBroker.exe",
]

MACOS_UPDATE_BG_PROCS = [
    "softwareupdated",
    "nsurlsessiond",
    "cloudd",
    "bird",
    "AssetCacheLocatorService",
    "mobileassetd",
]

BG_SYSTEM_PROCS = MACOS_UPDATE_BG_PROCS if IS_MACOS else WINDOWS_UPDATE_BG_EXES

TIMER_OPTIONS = {
    "دائم (بدون مؤقت)": None,
    "15 دقيقة": 15 * 60,
    "30 دقيقة": 30 * 60,
    "ساعة واحدة": 60 * 60,
}

# ثوابت Windows API لاختصارات لوحة المفاتيح العالمية
MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_NOREPEAT = 0x4000
WM_HOTKEY = 0x0312

HOTKEY_ID_TOGGLE_BLOCK = 1001   # Ctrl + Alt + B
HOTKEY_ID_PANIC_MODE = 1002     # Ctrl + Alt + P
HOTKEY_ID_RESET_ALL = 1003      # Ctrl + Alt + U


def is_admin():
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return True


def elevate_privileges_if_needed():
    if is_admin():
        return
    if IS_WINDOWS:
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, " ".join(sys.argv), None, 1
        )
        sys.exit(0)
    elif IS_MACOS:
        # في macOS نطلب صلاحيات المسؤول عبر osascript إذا لزم الأمر
        try:
            cmd_str = " ".join([f'"{arg}"' for arg in ([sys.executable] + sys.argv)])
            apple_script = f'do shell script {json.dumps(cmd_str)} with administrator privileges'
            subprocess.Popen(["osascript", "-e", apple_script])
            sys.exit(0)
        except Exception:
            pass


elevate_privileges_if_needed()

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class TokenBucket:
    """خوارزمية Token Bucket للتحكم الدقيق في السرعة دون تقطيع"""

    def __init__(self, rate_kbps):
        self.rate_bytes = max(1.0, rate_kbps) * 1024.0
        self.tokens = self.rate_bytes
        self.last_check = time.perf_counter()
        self.lock = threading.Lock()

    def update_rate(self, rate_kbps):
        with self.lock:
            self.rate_bytes = max(1.0, rate_kbps) * 1024.0
            if self.tokens > self.rate_bytes:
                self.tokens = self.rate_bytes

    def consume(self, packet_size):
        while True:
            with self.lock:
                now = time.perf_counter()
                elapsed = now - self.last_check
                self.last_check = now
                self.tokens += elapsed * self.rate_bytes
                if self.tokens > self.rate_bytes:
                    self.tokens = self.rate_bytes

                if self.tokens >= packet_size:
                    self.tokens -= packet_size
                    return
                wait_time = (packet_size - self.tokens) / self.rate_bytes
            time.sleep(min(wait_time, 0.04))


class ProcessLimitRule:
    """قاعدة حظر أو تقييد وإحصائيات خاصة بكل تطبيق"""

    def __init__(self, exe_name, dl_kbps=None, ul_kbps=None, is_blocked=False, expires_at=None):
        self.exe_name = exe_name
        self.dl_limit = dl_kbps
        self.ul_limit = ul_kbps
        self.is_blocked = is_blocked
        self.expires_at = expires_at
        self.dl_bucket = TokenBucket(dl_kbps if dl_kbps else 102400)
        self.ul_bucket = TokenBucket(ul_kbps if ul_kbps else 102400)

        self.total_dl_bytes = 0
        self.total_ul_bytes = 0
        self.prev_dl_bytes = 0
        self.prev_ul_bytes = 0
        self.current_dl_kbps = 0.0
        self.current_ul_kbps = 0.0
        self.is_active_now = False
        self.lock = threading.Lock()

    def set_limits(self, dl_kbps, ul_kbps, expires_at=None):
        with self.lock:
            self.dl_limit = dl_kbps
            self.ul_limit = ul_kbps
            if dl_kbps is None and ul_kbps is None and not self.is_blocked:
                self.expires_at = None
            else:
                self.expires_at = expires_at
            if dl_kbps is not None:
                self.dl_bucket.update_rate(dl_kbps)
            if ul_kbps is not None:
                self.ul_bucket.update_rate(ul_kbps)

    def set_blocked(self, blocked: bool, expires_at=None):
        with self.lock:
            self.is_blocked = blocked
            if blocked:
                self.current_dl_kbps = 0.0
                self.current_ul_kbps = 0.0
                self.expires_at = expires_at
            else:
                if self.dl_limit is None and self.ul_limit is None:
                    self.expires_at = None

    def clear_all_restrictions(self):
        with self.lock:
            self.is_blocked = False
            self.dl_limit = None
            self.ul_limit = None
            self.expires_at = None

    def get_remaining_seconds(self, now_ts=None):
        if now_ts is None:
            now_ts = time.time()
        with self.lock:
            if self.expires_at is None:
                return None
            return max(0, int(self.expires_at - now_ts))

    def add_traffic(self, pkt_len, is_inbound):
        with self.lock:
            if is_inbound:
                self.total_dl_bytes += pkt_len
            else:
                self.total_ul_bytes += pkt_len

    def calculate_speed(self):
        with self.lock:
            if self.is_blocked:
                self.current_dl_kbps = 0.0
                self.current_ul_kbps = 0.0
            else:
                self.current_dl_kbps = (self.total_dl_bytes - self.prev_dl_bytes) / 1024.0
                self.current_ul_kbps = (self.total_ul_bytes - self.prev_ul_bytes) / 1024.0
            self.prev_dl_bytes = self.total_dl_bytes
            self.prev_ul_bytes = self.total_ul_bytes


class PerAppNetController(ctk.CTk):
    def __init__(self):
        super().__init__()
        os_badge = "macOS" if IS_MACOS else "Windows"
        self.title(f"NetLimiter Pro ({os_badge}) - حظر وتحديد الإنترنت لكل برنامج وتطبيق")
        self.geometry("1080x835")
        self.minsize(980, 740)

        self._window_icon_photo = None
        self._temp_icon_path = None
        self.stats_window = None
        self.stats_item_widgets = {}
        self.stats_empty_label = None
        self.apply_window_icon()
        self.after(250, self.apply_window_icon)

        self.is_running = False
        self.is_window_visible = True
        self.windivert_handle = None
        self.worker_thread = None
        self.mapper_thread = None
        self.tray_icon = None
        self.hotkey_thread_id = None

        self.port_to_exe = {}
        self.port_map_lock = threading.Lock()

        self.app_rules = {}
        self.rules_lock = threading.Lock()

        self.quota_enabled = False
        self.quota_limit_gb = 10.0
        self.quota_used_bytes = 0
        self.quota_throttle_kbps = 64.0
        self.quota_exceeded = False
        self.quota_warned_85 = False
        self.manual_panic_mode = False
        self.quota_lock = threading.Lock()
        self.last_quota_save_time = time.time()

        self.global_quota_dl_bucket = TokenBucket(self.quota_throttle_kbps)
        self.global_quota_ul_bucket = TokenBucket(max(16.0, self.quota_throttle_kbps / 2.0))

        self.row_widgets = {}
        self.selected_exe = ctk.StringVar(value="")
        self.search_var = ctk.StringVar(value="")
        self.timer_choice_var = ctk.StringVar(value="دائم (بدون مؤقت)")
        self.autostart_var = ctk.BooleanVar(value=self.check_autostart_status())

        self.load_rules_from_json()

        self.build_ui()
        self.bind_in_app_shortcuts()
        self.start_global_hotkeys_listener()
        self.scan_active_network_apps()
        self.start_engine()
        self.setup_system_tray()
        self.schedule_ui_refresh()

        if "--minimized" in sys.argv:
            self.after(100, self.hide_to_tray)

    # ==========================================================
    # اختصارات لوحة المفاتيح العالمية (Global Hotkeys) وداخل التطبيق
    # ==========================================================
    def start_global_hotkeys_listener(self):
        if not IS_WINDOWS:
            return

        def _hotkey_worker():
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            self.hotkey_thread_id = kernel32.GetCurrentThreadId()

            user32.RegisterHotKey(None, HOTKEY_ID_TOGGLE_BLOCK, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, ord("B"))
            user32.RegisterHotKey(None, HOTKEY_ID_PANIC_MODE, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, ord("P"))
            user32.RegisterHotKey(None, HOTKEY_ID_RESET_ALL, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, ord("U"))

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == WM_HOTKEY:
                    hk_id = msg.wParam
                    if hk_id == HOTKEY_ID_TOGGLE_BLOCK:
                        self.after(0, self.hotkey_toggle_block_selected)
                    elif hk_id == HOTKEY_ID_PANIC_MODE:
                        self.after(0, self.toggle_manual_panic_mode)
                    elif hk_id == HOTKEY_ID_RESET_ALL:
                        self.after(0, lambda: self.reset_all_rules(skip_confirm=True))

            user32.UnregisterHotKey(None, HOTKEY_ID_TOGGLE_BLOCK)
            user32.UnregisterHotKey(None, HOTKEY_ID_PANIC_MODE)
            user32.UnregisterHotKey(None, HOTKEY_ID_RESET_ALL)

        threading.Thread(target=_hotkey_worker, daemon=True).start()

    def stop_global_hotkeys_listener(self):
        if IS_WINDOWS and self.hotkey_thread_id:
            try:
                ctypes.windll.user32.PostThreadMessageW(self.hotkey_thread_id, 0x0012, 0, 0)
            except Exception:
                pass

    def bind_in_app_shortcuts(self):
        mod_prefix = "Command" if IS_MACOS else "Control"
        self.bind(f"<{mod_prefix}-f>", lambda e: (self.entry_search.focus_set(), self.entry_search.select_range(0, "end")))
        self.bind(f"<{mod_prefix}-F>", lambda e: (self.entry_search.focus_set(), self.entry_search.select_range(0, "end")))
        self.bind(f"<{mod_prefix}-s>", lambda e: self.open_statistics_window())
        self.bind(f"<{mod_prefix}-S>", lambda e: self.open_statistics_window())
        self.bind(f"<{mod_prefix}-Key-1>", lambda e: self.apply_quick_preset(50))
        self.bind(f"<{mod_prefix}-Key-2>", lambda e: self.apply_quick_preset(150))
        self.bind(f"<{mod_prefix}-Key-3>", lambda e: self.apply_quick_preset(500))
        self.bind("<Control-Alt-b>", lambda e: self.hotkey_toggle_block_selected())
        self.bind("<Control-Alt-B>", lambda e: self.hotkey_toggle_block_selected())
        self.bind("<Control-Alt-p>", lambda e: self.toggle_manual_panic_mode())
        self.bind("<Control-Alt-P>", lambda e: self.toggle_manual_panic_mode())
        self.bind("<Control-Alt-u>", lambda e: self.reset_all_rules(skip_confirm=True))
        self.bind("<Control-Alt-U>", lambda e: self.reset_all_rules(skip_confirm=True))
        self.bind("<Delete>", self._on_delete_key_pressed)
        if IS_MACOS:
            self.bind("<BackSpace>", self._on_delete_key_pressed)

    def _on_delete_key_pressed(self, event):
        focused = self.focus_get()
        if isinstance(focused, ctk.CTkEntry) or (focused is not None and focused.winfo_class() == "Entry"):
            return
        self.clear_limit_for_selected()

    def hotkey_toggle_block_selected(self):
        exe_name = self.selected_exe.get()
        if not exe_name:
            self.send_tray_notification(
                "اختصار الحظر السريع (Ctrl+Alt+B)",
                "يرجى تحديد برنامج من القائمة داخل NetLimiter Pro أولاً.",
            )
            return

        self.toggle_block_selected_app()
        with self.rules_lock:
            rule = self.app_rules.get(exe_name)
            blocked_now = bool(rule and rule.is_blocked)

        if blocked_now:
            self.send_tray_notification(
                "🚫 تم قطع الإنترنت (Ctrl+Alt+B)",
                f"تم حظر الإنترنت فوراً عن البرنامج: {exe_name}",
            )
        else:
            self.send_tray_notification(
                "✅ تم فك الحظر (Ctrl+Alt+B)",
                f"تمت إعادة الاتصال بالإنترنت للبرنامج: {exe_name}",
            )

    def toggle_manual_panic_mode(self):
        try:
            speed_val = float(self.entry_quota_speed.get().strip())
            speed_val = max(5.0, speed_val)
        except ValueError:
            speed_val = self.quota_throttle_kbps

        with self.quota_lock:
            self.quota_throttle_kbps = speed_val
            self.global_quota_dl_bucket.update_rate(speed_val)
            self.global_quota_ul_bucket.update_rate(max(16.0, speed_val / 2.0))
            self.manual_panic_mode = not self.manual_panic_mode
            active_now = self.manual_panic_mode

        self.save_rules_to_json()
        self.update_panic_button_visual()
        self.schedule_ui_refresh_once()

        if active_now:
            self.lbl_status_bar.configure(
                text=f"🚨 تم تفعيل وضع الطوارئ الفوري (Ctrl+Alt+P)! سرعة الجهاز بالكامل مقيّدة عند {int(speed_val)} KB/s.",
                text_color="#EF233C",
            )
            self.send_tray_notification(
                "🚨 وضع الطوارئ الفوري مفعّل (Ctrl+Alt+P)",
                f"تم تقييد سرعة الإنترنت على الجهاز بالكامل إلى {int(speed_val)} KB/s.",
            )
        else:
            self.lbl_status_bar.configure(
                text="✅ تم إيقاف وضع الطوارئ الفوري وعادت سرعة الجهاز إلى الوضع الطبيعي.",
                text_color="#80ED99",
            )
            self.send_tray_notification(
                "✅ تم إيقاف وضع الطوارئ (Ctrl+Alt+P)",
                "عادت سرعة الإنترنت على الجهاز إلى الوضع الطبيعي.",
            )

    def update_panic_button_visual(self):
        if not hasattr(self, "btn_panic_mode"):
            return
        if self.manual_panic_mode:
            self.btn_panic_mode.configure(
                text="🚨 وضع الطوارئ: نشط (Ctrl+Alt+P)",
                fg_color="#D90429",
                hover_color="#9B2226",
            )
        else:
            self.btn_panic_mode.configure(
                text="🚨 وضع الطوارئ الفوري (Ctrl+Alt+P)",
                fg_color="#3A506B",
                hover_color="#D90429",
            )

    # ==========================================================
    # توليد الأيقونة المخصصة وتعيينها لشريط العنوان وشريط المهام وـ Tray
    # ==========================================================
    def generate_brand_icon_image(self, size=256):
        img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        scale = size / 256.0
        draw.ellipse(
            (int(8 * scale), int(8 * scale), int(248 * scale), int(248 * scale)),
            fill="#0077B6",
            outline="#4CC9F0",
            width=max(2, int(12 * scale)),
        )
        draw.ellipse(
            (int(24 * scale), int(24 * scale), int(232 * scale), int(232 * scale)),
            outline="#023E8A",
            width=max(1, int(4 * scale)),
        )
        dl_pts = [(88, 64), (112, 64), (112, 144), (132, 144), (100, 192), (68, 144), (88, 144)]
        draw.polygon([(int(x * scale), int(y * scale)) for x, y in dl_pts], fill="#FFFFFF")
        ul_pts = [(160, 192), (184, 192), (184, 112), (204, 112), (172, 64), (140, 112), (160, 112)]
        draw.polygon([(int(x * scale), int(y * scale)) for x, y in ul_pts], fill="#80ED99")
        return img

    def apply_window_icon(self):
        try:
            icon_img = self.generate_brand_icon_image(256)
            self._window_icon_photo = ImageTk.PhotoImage(icon_img.resize((64, 64), Image.LANCZOS))
            self.iconphoto(True, self._window_icon_photo)

            if IS_WINDOWS:
                if not self._temp_icon_path or not os.path.exists(self._temp_icon_path):
                    fd, tmp_ico = tempfile.mkstemp(prefix="netlimiter_icon_", suffix=".ico")
                    os.close(fd)
                    icon_img.save(
                        tmp_ico,
                        format="ICO",
                        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
                    )
                    self._temp_icon_path = tmp_ico
                self.wm_iconbitmap(self._temp_icon_path)
        except Exception:
            pass

    def create_tray_image(self):
        return self.generate_brand_icon_image(64)

    def setup_system_tray(self):
        try:
            menu = pystray.Menu(
                pystray.MenuItem("فتح لوحة التحكم (Open)", self.on_tray_show, default=True),
                pystray.MenuItem(
                    "تفعيل / إيقاف المحرك",
                    self.on_tray_toggle_engine,
                    checked=lambda item: self.is_running,
                ),
                pystray.MenuItem(
                    "وضع الطوارئ الفوري (Ctrl+Alt+P)",
                    self.on_tray_toggle_panic,
                    checked=lambda item: self.manual_panic_mode,
                ),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("إنهاء البرنامج بالكامل (Exit)", self.on_tray_exit),
            )
            self.tray_icon = pystray.Icon(
                "NetLimiterPro",
                self.create_tray_image(),
                "NetLimiter Pro - حظر وتحديد الإنترنت",
                menu,
            )
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
        except Exception:
            self.tray_icon = None

    def send_tray_notification(self, title, message):
        if self.tray_icon:
            try:
                self.tray_icon.notify(message, title)
            except Exception:
                pass

    def hide_to_tray(self):
        if self.tray_icon is None:
            self.iconify()
            return
        self.is_window_visible = False
        self.withdraw()
        self.send_tray_notification(
            "NetLimiter Pro",
            "البرنامج مستمر في الخلفية (Ctrl+Alt+B للحظر السريع | Ctrl+Alt+P لوضع الطوارئ).",
        )

    def show_from_tray(self):
        self.is_window_visible = True
        self.deiconify()
        self.apply_window_icon()
        self.lift()
        self.focus_force()

    def on_tray_show(self, icon=None, item=None):
        self.after(0, self.show_from_tray)

    def on_tray_toggle_engine(self, icon=None, item=None):
        self.after(0, self.toggle_engine)

    def on_tray_toggle_panic(self, icon=None, item=None):
        self.after(0, self.toggle_manual_panic_mode)

    def on_tray_exit(self, icon=None, item=None):
        self.after(0, self.full_shutdown)

    def full_shutdown(self):
        self.save_rules_to_json()
        self.stop_global_hotkeys_listener()
        self.stop_engine()
        if self.tray_icon:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        if self._temp_icon_path and os.path.exists(self._temp_icon_path):
            try:
                os.remove(self._temp_icon_path)
            except Exception:
                pass
        self.destroy()
        sys.exit(0)

    def get_selected_expiration_timestamp(self):
        label = self.timer_choice_var.get()
        seconds = TIMER_OPTIONS.get(label)
        if seconds is None:
            return None
        return time.time() + seconds

    def format_remaining_time(self, rem_seconds):
        if rem_seconds is None:
            return ""
        rem = max(0, int(rem_seconds))
        mins, secs = divmod(rem, 60)
        hours, mins = divmod(mins, 60)
        if hours > 0:
            return f"{hours}:{mins:02d}:{secs:02d}"
        return f"{mins:02d}:{secs:02d}"

    def build_rules_payload(self):
        apps_data = {}
        now_ts = time.time()
        with self.rules_lock:
            for exe_name, rule in self.app_rules.items():
                if rule.expires_at is not None and rule.expires_at <= now_ts:
                    continue
                if rule.is_blocked or rule.dl_limit is not None or rule.ul_limit is not None:
                    apps_data[exe_name] = {
                        "dl_limit": rule.dl_limit,
                        "ul_limit": rule.ul_limit,
                        "is_blocked": rule.is_blocked,
                        "expires_at": rule.expires_at,
                    }

        with self.quota_lock:
            quota_data = {
                "enabled": self.quota_enabled,
                "limit_gb": self.quota_limit_gb,
                "used_bytes": self.quota_used_bytes,
                "throttle_kbps": self.quota_throttle_kbps,
                "warned_85": self.quota_warned_85,
                "manual_panic_mode": self.manual_panic_mode,
            }

        return {
            "app_rules": apps_data,
            "quota": quota_data,
        }

    def save_rules_to_json(self, target_path=RULES_FILE):
        payload = self.build_rules_payload()
        try:
            with open(target_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=4)
            return True
        except Exception as e:
            print(f"Error saving rules: {e}")
            return False

    def load_rules_from_json(self, source_path=RULES_FILE, replace_existing=False):
        if not os.path.exists(source_path):
            return False
        try:
            with open(source_path, "r", encoding="utf-8") as f:
                saved_data = json.load(f)
            if not isinstance(saved_data, dict):
                return False

            apps_section = saved_data.get("app_rules", saved_data)
            if not isinstance(apps_section, dict):
                return False

            running_names = {
                (p.info.get("name") or "").lower()
                for p in psutil.process_iter(["name"])
            }
            now_ts = time.time()

            with self.rules_lock:
                if replace_existing:
                    for existing_rule in self.app_rules.values():
                        existing_rule.clear_all_restrictions()

                for exe_name, limits in apps_section.items():
                    if not isinstance(limits, dict) or exe_name == "quota":
                        continue
                    dl = limits.get("dl_limit")
                    ul = limits.get("ul_limit")
                    blocked = bool(limits.get("is_blocked", False))
                    exp_at = limits.get("expires_at")

                    if exp_at is not None and float(exp_at) <= now_ts:
                        continue

                    if blocked or dl is not None or ul is not None:
                        matched_key = None
                        for k in self.app_rules.keys():
                            if k.lower() == exe_name.lower():
                                matched_key = k
                                break
                        if matched_key is None:
                            rule = ProcessLimitRule(exe_name, dl, ul, blocked, expires_at=exp_at)
                            rule.is_active_now = exe_name.lower() in running_names
                            self.app_rules[exe_name] = rule
                        else:
                            self.app_rules[matched_key].set_blocked(blocked, expires_at=exp_at)
                            self.app_rules[matched_key].set_limits(dl, ul, expires_at=exp_at)

            quota_section = saved_data.get("quota")
            if isinstance(quota_section, dict):
                with self.quota_lock:
                    self.quota_enabled = bool(quota_section.get("enabled", False))
                    self.quota_limit_gb = float(quota_section.get("limit_gb", 10.0))
                    self.quota_used_bytes = int(quota_section.get("used_bytes", 0))
                    self.quota_throttle_kbps = float(quota_section.get("throttle_kbps", 64.0))
                    self.quota_warned_85 = bool(quota_section.get("warned_85", False))
                    self.manual_panic_mode = bool(quota_section.get("manual_panic_mode", False))

                    self.global_quota_dl_bucket.update_rate(self.quota_throttle_kbps)
                    self.global_quota_ul_bucket.update_rate(max(16.0, self.quota_throttle_kbps / 2.0))
                    limit_bytes = int(self.quota_limit_gb * (1024**3))
                    self.quota_exceeded = bool(self.quota_enabled and self.quota_used_bytes >= limit_bytes)

            return True
        except Exception as e:
            print(f"Error loading rules: {e}")
            return False

    # ==========================================================
    # تصدير واستيراد نسخة احتياطية من القواعد (JSON)
    # ==========================================================
    def export_rules_backup(self):
        default_name = f"net_rules_backup_{time.strftime('%Y%m%d_%H%M')}.json"
        save_path = filedialog.asksaveasfilename(
            title="تصدير نسخة احتياطية من قواعد الحظر والسرعة",
            initialdir=APP_DIR,
            initialfile=default_name,
            defaultextension=".json",
            filetypes=[("ملفات قواعد JSON", "*.json"), ("جميع الملفات", "*.*")],
        )
        if not save_path:
            return

        if self.save_rules_to_json(save_path):
            self.lbl_status_bar.configure(
                text=f"تم تصدير النسخة الاحتياطية بنجاح إلى: {os.path.basename(save_path)}",
                text_color="#80ED99",
            )
        else:
            messagebox.showerror("خطأ في التصدير", "تعذر حفظ ملف النسخة الاحتياطية في المسار المحدد.")

    def import_rules_backup(self):
        open_path = filedialog.askopenfilename(
            title="استيراد نسخة احتياطية من قواعد الحظر والسرعة",
            initialdir=APP_DIR,
            filetypes=[("ملفات قواعد JSON", "*.json"), ("جميع الملفات", "*.*")],
        )
        if not open_path:
            return

        mode_choice = messagebox.askyesnocancel(
            "طريقة استيراد القواعد",
            "كيف تريد تطبيق القواعد الموجودة في الملف الاحتياطي؟\n\n"
            "• اضغط [نعم / Yes] لـ: استبدال القواعد الحالية بالكامل بقواعد الملف المستورد.\n"
            "• اضغط [لا / No] لـ: دمج قواعد الملف المستورد مع قواعدك الحالية.\n"
            "• اضغط [إلغاء / Cancel] للتراجع.",
        )
        if mode_choice is None:
            return

        success = self.load_rules_from_json(open_path, replace_existing=bool(mode_choice))
        if not success:
            messagebox.showerror(
                "ملف غير صالح",
                "الملف المحدد لا يحتوي على بنية قواعد صالحة لبرنامج NetLimiter Pro.",
            )
            return

        self.save_rules_to_json(RULES_FILE)

        self.quota_enable_var.set(self.quota_enabled)
        self.entry_quota_gb.delete(0, "end")
        self.entry_quota_gb.insert(0, f"{self.quota_limit_gb:g}")
        self.entry_quota_speed.delete(0, "end")
        self.entry_quota_speed.insert(0, f"{int(self.quota_throttle_kbps)}")
        self.update_panic_button_visual()

        if self.selected_exe.get():
            self.select_process(self.selected_exe.get())

        self.schedule_ui_refresh_once()
        blocked_count = sum(1 for r in self.app_rules.values() if r.is_blocked)
        limited_count = sum(
            1 for r in self.app_rules.values() if not r.is_blocked and (r.dl_limit is not None or r.ul_limit is not None)
        )
        self.lbl_status_bar.configure(
            text=f"تم استيراد القواعد بنجاح | المحظورة: {blocked_count} | المقيدة السرعة: {limited_count}",
            text_color="#80ED99",
        )

    def _get_mac_plist_path(self):
        return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", f"{MAC_PLIST_ID}.plist")

    def check_autostart_status(self):
        if IS_MACOS:
            return os.path.exists(self._get_mac_plist_path())
        if IS_WINDOWS:
            try:
                result = subprocess.run(
                    ["schtasks", "/Query", "/TN", TASK_NAME],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                return result.returncode == 0
            except Exception:
                return False
        return False

    def toggle_autostart(self):
        enable = self.autostart_var.get()
        if IS_MACOS:
            plist_path = self._get_mac_plist_path()
            if enable:
                os.makedirs(os.path.dirname(plist_path), exist_ok=True)
                prog_args = (
                    f"<string>{sys.executable}</string><string>--minimized</string>"
                    if getattr(sys, "frozen", False)
                    else f"<string>{sys.executable}</string><string>{os.path.abspath(__file__)}</string><string>--minimized</string>"
                )
                plist_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{MAC_PLIST_ID}</string>
    <key>ProgramArguments</key><array>{prog_args}</array>
    <key>RunAtLoad</key><true/>
</dict>
</plist>"""
                try:
                    with open(plist_path, "w", encoding="utf-8") as f:
                        f.write(plist_xml)
                    self.lbl_status_bar.configure(
                        text="تم تفعيل التشغيل التلقائي مع بدء تشغيل macOS بنجاح.",
                        text_color="#80ED99",
                    )
                except Exception:
                    self.autostart_var.set(False)
            else:
                if os.path.exists(plist_path):
                    os.remove(plist_path)
                self.lbl_status_bar.configure(
                    text="تم إيقاف التشغيل التلقائي مع macOS.",
                    text_color="#F77F00",
                )
            return

        if enable:
            if getattr(sys, "frozen", False):
                target_cmd = f'"{sys.executable}" --minimized'
            else:
                script_path = os.path.abspath(__file__)
                target_cmd = f'"{sys.executable}" "{script_path}" --minimized'

            cmd = [
                "schtasks",
                "/Create",
                "/F",
                "/RL",
                "HIGHEST",
                "/SC",
                "ONLOGON",
                "/TN",
                TASK_NAME,
                "/TR",
                target_cmd,
            ]
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if res.returncode == 0:
                self.lbl_status_bar.configure(
                    text="تم تفعيل التشغيل التلقائي في الخلفية مع ويندوز بنجاح.",
                    text_color="#80ED99",
                )
            else:
                self.autostart_var.set(False)
                self.lbl_status_bar.configure(
                    text="تعذر إنشاء مهمة التشغيل التلقائي في الويندوز.",
                    text_color="#EF233C",
                )
        else:
            cmd = ["schtasks", "/Delete", "/F", "/TN", TASK_NAME]
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.lbl_status_bar.configure(
                text="تم إيقاف التشغيل التلقائي مع الويندوز.",
                text_color="#F77F00",
            )

    def build_ui(self):
        # 1. الشريط العلوي
        top_bar = ctk.CTkFrame(self, corner_radius=10)
        top_bar.pack(fill="x", padx=15, pady=(12, 6))

        ctk.CTkLabel(
            top_bar,
            text="NetLimiter Pro - حظر وتحديد الإنترنت لكل برنامج",
            font=ctk.CTkFont(family="Tahoma", size=15, weight="bold"),
        ).pack(side="right", padx=15, pady=10)

        self.btn_engine = ctk.CTkButton(
            top_bar,
            text="المحرك نشط ●",
            width=105,
            fg_color="#2B9348",
            hover_color="#007F5F",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            command=self.toggle_engine,
        )
        self.btn_engine.pack(side="left", padx=(12, 6), pady=8)

        ctk.CTkButton(
            top_bar,
            text="📥 استيراد القواعد",
            width=115,
            fg_color="#3A506B",
            hover_color="#1C2541",
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            command=self.import_rules_backup,
        ).pack(side="left", padx=4, pady=8)

        ctk.CTkButton(
            top_bar,
            text="📤 تصدير القواعد",
            width=115,
            fg_color="#0077B6",
            hover_color="#023E8A",
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            command=self.export_rules_backup,
        ).pack(side="left", padx=4, pady=8)

        autostart_label = "تشغيل مع macOS" if IS_MACOS else "تشغيل مع الويندوز"
        self.chk_autostart = ctk.CTkCheckBox(
            top_bar,
            text=autostart_label,
            variable=self.autostart_var,
            font=ctk.CTkFont(family="Tahoma", size=12),
            command=self.toggle_autostart,
        )
        self.chk_autostart.pack(side="left", padx=8, pady=8)

        # 2. بطاقة حماية الباقة وسقف الاستهلاك ووضع الطوارئ الفوري
        quota_frame = ctk.CTkFrame(self, corner_radius=10, border_width=1, border_color="#1D3557")
        quota_frame.pack(fill="x", padx=15, pady=4)

        q_top = ctk.CTkFrame(quota_frame, fg_color="transparent")
        q_top.pack(fill="x", padx=12, pady=(8, 4))

        self.quota_enable_var = ctk.BooleanVar(value=self.quota_enabled)
        ctk.CTkCheckBox(
            q_top,
            text="سقف الباقة (GB):",
            variable=self.quota_enable_var,
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            text_color="#4CC9F0",
            command=self.apply_quota_settings,
        ).pack(side="right", padx=(5, 0))

        self.entry_quota_gb = ctk.CTkEntry(q_top, width=56, justify="center")
        self.entry_quota_gb.insert(0, f"{self.quota_limit_gb:g}")
        self.entry_quota_gb.pack(side="right", padx=5)

        ctk.CTkLabel(
            q_top,
            text="سرعة الطوارئ (KB/s):",
            font=ctk.CTkFont(family="Tahoma", size=12),
        ).pack(side="right", padx=(8, 4))

        self.entry_quota_speed = ctk.CTkEntry(q_top, width=56, justify="center")
        self.entry_quota_speed.insert(0, f"{int(self.quota_throttle_kbps)}")
        self.entry_quota_speed.pack(side="right", padx=4)

        ctk.CTkButton(
            q_top,
            text="حفظ السقف",
            width=72,
            height=26,
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            fg_color="#0077B6",
            hover_color="#023E8A",
            command=self.apply_quota_settings,
        ).pack(side="right", padx=6)

        self.btn_panic_mode = ctk.CTkButton(
            q_top,
            text="🚨 وضع الطوارئ الفوري (Ctrl+Alt+P)",
            height=26,
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            fg_color="#3A506B",
            hover_color="#D90429",
            command=self.toggle_manual_panic_mode,
        )
        self.btn_panic_mode.pack(side="left", padx=(6, 0))
        self.update_panic_button_visual()

        ctk.CTkButton(
            q_top,
            text="تصفير الباقة",
            width=76,
            height=26,
            font=ctk.CTkFont(family="Tahoma", size=11),
            fg_color="#495057",
            hover_color="#343A40",
            command=self.reset_quota_counter,
        ).pack(side="left", padx=4)

        q_bottom = ctk.CTkFrame(quota_frame, fg_color="transparent")
        q_bottom.pack(fill="x", padx=12, pady=(2, 8))

        self.lbl_quota_status = ctk.CTkLabel(
            q_bottom,
            text="المستهلك من السقف: 0.00 GB / 10.00 GB (0%)",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            text_color="#80ED99",
        )
        self.lbl_quota_status.pack(side="right", padx=(0, 10))

        self.quota_progress = ctk.CTkProgressBar(q_bottom, height=12, corner_radius=6)
        self.quota_progress.set(0.0)
        self.quota_progress.pack(side="left", fill="x", expand=True, padx=(0, 10))

        # 3. لوحة التحكم الفوري في البرنامج المحدد والمؤقت الزمني
        control_panel = ctk.CTkFrame(self, corner_radius=10)
        control_panel.pack(fill="x", padx=15, pady=4)

        row1 = ctk.CTkFrame(control_panel, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(10, 4))

        ctk.CTkLabel(
            row1,
            text="البرنامج المحدد:",
            font=ctk.CTkFont(family="Tahoma", size=13, weight="bold"),
        ).pack(side="right", padx=(5, 5))

        self.lbl_selected_app = ctk.CTkLabel(
            row1,
            text="اختر برنامجاً من القائمة",
            font=ctk.CTkFont(family="Tahoma", size=13, weight="bold"),
            text_color="#4CC9F0",
        )
        self.lbl_selected_app.pack(side="right", padx=(5, 15))

        self.entry_ul = ctk.CTkEntry(row1, width=72, justify="center", placeholder_text="مفتوح")
        self.entry_ul.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(row1, text="حد الرفع (KB/s):", font=ctk.CTkFont(family="Tahoma", size=12)).pack(
            side="left", padx=(4, 4)
        )

        self.entry_dl = ctk.CTkEntry(row1, width=72, justify="center", placeholder_text="مفتوح")
        self.entry_dl.pack(side="left", padx=(8, 4))
        ctk.CTkLabel(row1, text="حد التحميل (KB/s):", font=ctk.CTkFont(family="Tahoma", size=12)).pack(
            side="left", padx=(4, 4)
        )

        # صف الأزرار السريعة بضغطة واحدة + المؤقت الزمني التلقائي
        presets_row = ctk.CTkFrame(control_panel, fg_color="transparent")
        presets_row.pack(fill="x", padx=12, pady=(2, 4))

        ctk.CTkLabel(
            presets_row,
            text="⚡ سرعة فورية:",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            text_color="#ADB5BD",
        ).pack(side="right", padx=(4, 6))

        key_prefix = "Cmd" if IS_MACOS else "Ctrl"
        for idx_s, speed_val in enumerate([50, 150, 500], start=1):
            ctk.CTkButton(
                presets_row,
                text=f"{speed_val} KB/s ({key_prefix}+{idx_s})",
                width=116,
                height=26,
                font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
                fg_color="#1D3557",
                hover_color="#2B4C7E",
                border_width=1,
                border_color="#4CC9F0",
                command=lambda s=speed_val: self.apply_quick_preset(s),
            ).pack(side="right", padx=3)

        self.timer_menu = ctk.CTkOptionMenu(
            presets_row,
            variable=self.timer_choice_var,
            values=list(TIMER_OPTIONS.keys()),
            width=155,
            height=26,
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            fg_color="#1D3557",
            button_color="#0077B6",
            button_hover_color="#023E8A",
        )
        self.timer_menu.pack(side="left", padx=(4, 0))

        ctk.CTkLabel(
            presets_row,
            text="⏱️ مدة الحظر / التقييد:",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            text_color="#4CC9F0",
        ).pack(side="left", padx=(8, 6))

        action_row = ctk.CTkFrame(control_panel, fg_color="transparent")
        action_row.pack(fill="x", padx=12, pady=(4, 10))

        self.btn_block_toggle = ctk.CTkButton(
            action_row,
            text="🚫 قطع وحظر الإنترنت (Ctrl+Alt+B)",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#D90429",
            hover_color="#9B2226",
            command=self.toggle_block_selected_app,
        )
        self.btn_block_toggle.pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            action_row,
            text="تطبيق حد السرعة",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#0077B6",
            hover_color="#023E8A",
            command=self.apply_limit_to_selected,
        ).pack(side="right", padx=5)

        ctk.CTkButton(
            action_row,
            text="إعادة الإنترنت (Del)",
            font=ctk.CTkFont(family="Tahoma", size=12),
            fg_color="#2B9348",
            hover_color="#007F5F",
            command=self.clear_limit_for_selected,
        ).pack(side="right", padx=5)

        ctk.CTkButton(
            action_row,
            text="🔓 إلغاء جميع القيود (Ctrl+Alt+U)",
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#E85D04",
            hover_color="#DC2F02",
            command=self.reset_all_rules,
        ).pack(side="right", padx=5)

        ctk.CTkButton(
            action_row,
            text="إنهاء كامل",
            width=80,
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#6C757D",
            hover_color="#495057",
            command=self.full_shutdown,
        ).pack(side="left")

        # 4. شريط البحث، حظر تحديثات النظام، الإحصائيات، وإضافة تطبيق
        filter_bar = ctk.CTkFrame(self, fg_color="transparent")
        filter_bar.pack(fill="x", padx=15, pady=(4, 2))

        self.entry_search = ctk.CTkEntry(
            filter_bar,
            width=175,
            textvariable=self.search_var,
            placeholder_text=f"🔍 بحث ({key_prefix}+F)...",
            font=ctk.CTkFont(family="Tahoma", size=12),
        )
        self.entry_search.pack(side="right")

        sys_btn_txt = (
            "🛡️ حظر تحديثات macOS وخدمات الخلفية"
            if IS_MACOS
            else "🛡️ حظر تحديثات ويندوز وخدمات الخلفية"
        )
        ctk.CTkButton(
            filter_bar,
            text=sys_btn_txt,
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#9D0208",
            hover_color="#6A040F",
            command=self.block_or_throttle_windows_updates,
        ).pack(side="right", padx=5)

        pick_btn_txt = "🚫➕ اختيار تطبيق (.app)" if IS_MACOS else "🚫➕ اختيار ملف EXE"
        ctk.CTkButton(
            filter_bar,
            text=pick_btn_txt,
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#7209B7",
            hover_color="#560BAD",
            command=self.browse_and_block_exe,
        ).pack(side="right", padx=4)

        ctk.CTkButton(
            filter_bar,
            text=f"📊 الإحصائيات ({key_prefix}+S)",
            width=135,
            font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
            fg_color="#0096C7",
            hover_color="#0077B6",
            command=self.open_statistics_window,
        ).pack(side="right", padx=4)

        ctk.CTkButton(
            filter_bar,
            text="🔄 تحديث المتصل",
            width=105,
            font=ctk.CTkFont(family="Tahoma", size=12),
            fg_color="#3A506B",
            hover_color="#1C2541",
            command=self.scan_active_network_apps,
        ).pack(side="right", padx=4)

        ctk.CTkButton(
            filter_bar,
            text="تصفير العداد",
            width=80,
            font=ctk.CTkFont(family="Tahoma", size=11),
            fg_color="#495057",
            hover_color="#343A40",
            command=self.reset_all_stats,
        ).pack(side="left")

        # 5. ترويسة الجدول
        table_header = ctk.CTkFrame(self, height=34, corner_radius=6, fg_color="#1D2D44")
        table_header.pack(fill="x", padx=15, pady=(4, 2))
        table_header.grid_columnconfigure(0, weight=2)
        table_header.grid_columnconfigure(1, weight=1)
        table_header.grid_columnconfigure(2, weight=1)
        table_header.grid_columnconfigure(3, weight=1)
        table_header.grid_columnconfigure(4, weight=2)

        col0_title = "اسم البرنامج / التطبيق" if IS_MACOS else "اسم البرنامج / التطبيق (EXE)"
        headers = [
            (col0_title, 0),
            ("سرعة التحميل", 1),
            ("سرعة الرفع", 2),
            ("المسحوب", 3),
            ("حالة الاتصال / الحد والمؤقت", 4),
        ]
        for text, col in headers:
            ctk.CTkLabel(
                table_header,
                text=text,
                font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
                text_color="#E0E1DD",
            ).grid(row=0, column=col, pady=5, padx=8, sticky="ew")

        # 6. قائمة البرامج القابلة للتمرير
        self.scroll_frame = ctk.CTkScrollableFrame(self, corner_radius=10)
        self.scroll_frame.pack(fill="both", expand=True, padx=15, pady=(2, 6))
        self.scroll_frame.grid_columnconfigure(0, weight=2)
        self.scroll_frame.grid_columnconfigure(1, weight=1)
        self.scroll_frame.grid_columnconfigure(2, weight=1)
        self.scroll_frame.grid_columnconfigure(3, weight=1)
        self.scroll_frame.grid_columnconfigure(4, weight=2)

        blocked_count = sum(1 for r in self.app_rules.values() if r.is_blocked)
        limited_count = sum(
            1 for r in self.app_rules.values() if not r.is_blocked and (r.dl_limit is not None or r.ul_limit is not None)
        )
        init_msg = (
            f"جاهز | المحظورة: {blocked_count} | المقيدة: {limited_count}  —  "
            "اختصارات سريعة: Ctrl+Alt+B (حظر/فك) | Ctrl+Alt+P (وضع الطوارئ) | Ctrl+Alt+U (فك الكل)"
        )
        self.lbl_status_bar = ctk.CTkLabel(
            self,
            text=init_msg,
            font=ctk.CTkFont(family="Tahoma", size=11),
            text_color="#80ED99" if (blocked_count + limited_count) > 0 else "#ADB5BD",
        )
        self.lbl_status_bar.pack(pady=(0, 8))

    # ==========================================================
    # التحقق من المؤقتات المنتهية وفك القيود تلقائياً
    # ==========================================================
    def check_expired_timers(self):
        now_ts = time.time()
        expired_apps = []

        with self.rules_lock:
            for exe_name, rule in self.app_rules.items():
                with rule.lock:
                    if rule.expires_at is not None and now_ts >= rule.expires_at:
                        rule.is_blocked = False
                        rule.dl_limit = None
                        rule.ul_limit = None
                        rule.expires_at = None
                        expired_apps.append(exe_name)

        if expired_apps:
            self.save_rules_to_json()
            if self.selected_exe.get() in expired_apps:
                self.select_process(self.selected_exe.get())

            names_str = "، ".join(expired_apps)
            self.lbl_status_bar.configure(
                text=f"⏱️ انتهى المؤقت الزمني وعادت السرعة الكاملة تلقائياً للبرنامج: {names_str}",
                text_color="#80ED99",
            )
            self.send_tray_notification(
                "انتهى المؤقت الزمني - NetLimiter Pro",
                f"تم فك القيود وإعادة السرعة الكاملة تلقائياً لـ: {names_str}",
            )

    # ==========================================================
    # نافذة الإحصائيات التفاعلية الحية وتصدير التقرير (CSV / TXT)
    # ==========================================================
    def export_statistics_report(self):
        with self.rules_lock:
            entries = []
            total_dl_all = 0
            total_ul_all = 0
            for rule in self.app_rules.values():
                with rule.lock:
                    dl_b = rule.total_dl_bytes
                    ul_b = rule.total_ul_bytes
                    blocked = rule.is_blocked
                    dl_lim = rule.dl_limit
                    ul_lim = rule.ul_limit
                tot_b = dl_b + ul_b
                total_dl_all += dl_b
                total_ul_all += ul_b
                if tot_b > 0:
                    entries.append((rule.exe_name, dl_b, ul_b, tot_b, blocked, dl_lim, ul_lim))

        if not entries:
            messagebox.showinfo(
                "لا توجد بيانات للتصدير",
                "لم يتم تسجيل أي استهلاك بيانات بعد في هذه الجلسة لتصديره.",
                parent=self.stats_window if (self.stats_window and self.stats_window.winfo_exists()) else self,
            )
            return

        entries.sort(key=lambda item: item[3], reverse=True)
        grand_total = total_dl_all + total_ul_all

        default_name = f"net_usage_report_{time.strftime('%Y%m%d_%H%M')}.csv"
        save_path = filedialog.asksaveasfilename(
            parent=self.stats_window if (self.stats_window and self.stats_window.winfo_exists()) else self,
            title="تصدير تقرير استهلاك الإنترنت",
            initialdir=APP_DIR,
            initialfile=default_name,
            defaultextension=".csv",
            filetypes=[
                ("ملف جداول Excel (CSV)", "*.csv"),
                ("ملف نصي منسق (TXT)", "*.txt"),
            ],
        )
        if not save_path:
            return

        try:
            ext = os.path.splitext(save_path)[1].lower()
            timestamp_str = time.strftime("%Y-%m-%d %H:%M:%S")

            if ext == ".txt":
                lines = [
                    "=" * 78,
                    "تقرير استهلاك الإنترنت لكل برنامج - NetLimiter Pro",
                    f"تاريخ التقرير: {timestamp_str}",
                    "=" * 78,
                    f"إجمالي الاستهلاك الكلي : {self.format_bytes(grand_total)}",
                    f"إجمالي التحميل (DL)    : {self.format_bytes(total_dl_all)}",
                    f"إجمالي الرفع (UL)      : {self.format_bytes(total_ul_all)}",
                    f"عدد البرامج النشطة     : {len(entries)}",
                    "-" * 78,
                    f"{'#':<4} {'اسم البرنامج':<28} {'التحميل':<12} {'الرفع':<12} {'الإجمالي':<12} {'النسبة':<8} {'الحالة'}",
                    "-" * 78,
                ]
                for idx, (exe_name, dl_b, ul_b, tot_b, blocked, dl_lim, ul_lim) in enumerate(entries, start=1):
                    pct = (tot_b / max(1, grand_total)) * 100.0
                    if blocked:
                        status_txt = "محظور"
                    elif dl_lim is not None or ul_lim is not None:
                        status_txt = f"مقيّد ({int(dl_lim) if dl_lim else '∞'} KB/s)"
                    else:
                        status_txt = "مفتوح"
                    lines.append(
                        f"{idx:<4} {exe_name:<28} {self.format_bytes(dl_b):<12} {self.format_bytes(ul_b):<12} "
                        f"{self.format_bytes(tot_b):<12} {pct:>5.1f}%   {status_txt}"
                    )
                lines.append("=" * 78)
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines))
            else:
                with open(save_path, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.writer(f)
                    writer.writerow(["تاريخ التقرير", timestamp_str])
                    writer.writerow([
                        "إجمالي الاستهلاك",
                        self.format_bytes(grand_total),
                        "إجمالي التحميل",
                        self.format_bytes(total_dl_all),
                        "إجمالي الرفع",
                        self.format_bytes(total_ul_all),
                    ])
                    writer.writerow([])
                    writer.writerow([
                        "الترتيب",
                        "اسم البرنامج",
                        "التحميل",
                        "الرفع",
                        "الإجمالي",
                        "النسبة المئوية (%)",
                        "التحميل (Bytes)",
                        "الرفع (Bytes)",
                        "الإجمالي (Bytes)",
                        "الحالة",
                    ])
                    for idx, (exe_name, dl_b, ul_b, tot_b, blocked, dl_lim, ul_lim) in enumerate(entries, start=1):
                        pct = (tot_b / max(1, grand_total)) * 100.0
                        if blocked:
                            status_txt = "محظور"
                        elif dl_lim is not None or ul_lim is not None:
                            status_txt = f"مقيّد ({int(dl_lim) if dl_lim else '∞'} KB/s)"
                        else:
                            status_txt = "مفتوح"
                        writer.writerow([
                            idx,
                            exe_name,
                            self.format_bytes(dl_b),
                            self.format_bytes(ul_b),
                            self.format_bytes(tot_b),
                            f"{pct:.2f}%",
                            dl_b,
                            ul_b,
                            tot_b,
                            status_txt,
                        ])

            self.lbl_status_bar.configure(
                text=f"تم تصدير تقرير الإحصائيات بنجاح إلى: {os.path.basename(save_path)}",
                text_color="#80ED99",
            )
            messagebox.showinfo(
                "تم تصدير التقرير",
                f"تم حفظ تقرير استهلاك الإنترنت بنجاح:\n{save_path}",
                parent=self.stats_window if (self.stats_window and self.stats_window.winfo_exists()) else self,
            )
        except Exception as e:
            messagebox.showerror(
                "خطأ في التصدير",
                f"تعذر حفظ ملف التقرير:\n{e}",
                parent=self.stats_window if (self.stats_window and self.stats_window.winfo_exists()) else self,
            )

    def open_statistics_window(self):
        if self.stats_window is not None and self.stats_window.winfo_exists():
            self.stats_window.lift()
            self.stats_window.focus_force()
            self.populate_statistics_window()
            return

        self.stats_item_widgets = {}
        self.stats_empty_label = None

        win = ctk.CTkToplevel(self)
        win.title("📊 إحصائيات استهلاك الإنترنت الحية - NetLimiter Pro")
        win.geometry("890x590")
        win.minsize(790, 480)
        win.transient(self)
        self.stats_window = win

        if IS_WINDOWS and self._temp_icon_path and os.path.exists(self._temp_icon_path):
            try:
                win.after(150, lambda: win.wm_iconbitmap(self._temp_icon_path))
            except Exception:
                pass

        header = ctk.CTkFrame(win, corner_radius=10)
        header.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkLabel(
            header,
            text="📊 ترتيب أكثر البرامج استهلاكاً (تحديث تلقائي حي كل ثانية ●)",
            font=ctk.CTkFont(family="Tahoma", size=13, weight="bold"),
            text_color="#4CC9F0",
        ).pack(side="right", padx=14, pady=10)

        ctk.CTkButton(
            header,
            text="تصفير الإحصائيات",
            width=110,
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            fg_color="#495057",
            hover_color="#343A40",
            command=lambda: (self.reset_all_stats(), self.populate_statistics_window()),
        ).pack(side="left", padx=(10, 4), pady=8)

        ctk.CTkButton(
            header,
            text="📄 تصدير التقرير",
            width=115,
            font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
            fg_color="#0077B6",
            hover_color="#023E8A",
            command=self.export_statistics_report,
        ).pack(side="left", padx=4, pady=8)

        summary_frame = ctk.CTkFrame(win, fg_color="transparent")
        summary_frame.pack(fill="x", padx=14, pady=4)
        for col_i in range(4):
            summary_frame.grid_columnconfigure(col_i, weight=1)

        self.stat_cards = {}
        card_defs = [
            ("total", "إجمالي الاستهلاك", "#4CC9F0", 0),
            ("dl", "إجمالي التحميل ⬇", "#80ED99", 1),
            ("ul", "إجمالي الرفع ⬆", "#F77F00", 2),
            ("apps", "برامج استهلكت بيانات", "#E0E1DD", 3),
        ]
        for key, title_txt, color_hex, c_idx in card_defs:
            card = ctk.CTkFrame(summary_frame, corner_radius=8, border_width=1, border_color="#1D3557")
            card.grid(row=0, column=c_idx, padx=4, sticky="ew")
            ctk.CTkLabel(
                card,
                text=title_txt,
                font=ctk.CTkFont(family="Tahoma", size=11),
                text_color="#ADB5BD",
            ).pack(pady=(6, 2))
            val_lbl = ctk.CTkLabel(
                card,
                text="0 KB",
                font=ctk.CTkFont(family="Tahoma", size=14, weight="bold"),
                text_color=color_hex,
            )
            val_lbl.pack(pady=(0, 8))
            self.stat_cards[key] = val_lbl

        self.stats_scroll = ctk.CTkScrollableFrame(win, corner_radius=10)
        self.stats_scroll.pack(fill="both", expand=True, padx=14, pady=(6, 12))
        self.stats_scroll.grid_columnconfigure(0, weight=1)

        self.populate_statistics_window()

    def select_from_stats(self, exe_name):
        self.search_var.set("")
        self.schedule_ui_refresh_once()
        self.select_process(exe_name)
        self.lbl_status_bar.configure(
            text=f"تم تحديد ({exe_name}) من الإحصائيات — يمكنك الآن ضبط سرعته أو حظره.",
            text_color="#4CC9F0",
        )
        self.populate_statistics_window()

    def toggle_throttle_50_from_stats(self, exe_name):
        exp_at = self.get_selected_expiration_timestamp()
        with self.rules_lock:
            rule = self.app_rules.get(exe_name)
            if rule is None:
                rule = ProcessLimitRule(exe_name, dl_kbps=50.0, ul_kbps=25.0, is_blocked=False, expires_at=exp_at)
                self.app_rules[exe_name] = rule
                throttled = True
            else:
                is_already_limited = (not rule.is_blocked) and (rule.dl_limit is not None or rule.ul_limit is not None)
                if is_already_limited:
                    rule.clear_all_restrictions()
                    throttled = False
                else:
                    rule.set_blocked(False)
                    rule.set_limits(50.0, 25.0, expires_at=exp_at)
                    throttled = True

        self.save_rules_to_json()
        self.search_var.set("")
        self.schedule_ui_refresh_once()
        self.select_process(exe_name)
        self.populate_statistics_window()

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if (throttled and exp_at is not None) else ""
        if throttled:
            self.lbl_status_bar.configure(
                text=f"تم تقييد ({exe_name}) إلى 50 KB/s تحميل و 25 KB/s رفع{timer_note}.",
                text_color="#80ED99",
            )
        else:
            self.lbl_status_bar.configure(
                text=f"تم إلغاء التقييد وإعادة السرعة الكاملة للبرنامج ({exe_name}).",
                text_color="#4CC9F0",
            )

    def toggle_block_from_stats(self, exe_name):
        exp_at = self.get_selected_expiration_timestamp()
        with self.rules_lock:
            rule = self.app_rules.get(exe_name)
            if rule is None:
                rule = ProcessLimitRule(exe_name, is_blocked=True, expires_at=exp_at)
                self.app_rules[exe_name] = rule
                new_state = True
            else:
                new_state = not rule.is_blocked
                if new_state:
                    rule.set_blocked(True, expires_at=exp_at)
                else:
                    rule.clear_all_restrictions()

        self.save_rules_to_json()
        self.search_var.set("")
        self.schedule_ui_refresh_once()
        self.select_process(exe_name)
        self.populate_statistics_window()

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if (new_state and exp_at is not None) else ""
        if new_state:
            self.lbl_status_bar.configure(
                text=f"تم قطع وحظر الإنترنت مباشرة عن ({exe_name}){timer_note}.",
                text_color="#EF233C",
            )
        else:
            self.lbl_status_bar.configure(
                text=f"تم فك الحظر وإعادة الإنترنت للبرنامج ({exe_name}).",
                text_color="#80ED99",
            )

    def populate_statistics_window(self):
        if self.stats_window is None or not self.stats_window.winfo_exists():
            return

        now_ts = time.time()
        with self.rules_lock:
            entries = []
            total_dl_all = 0
            total_ul_all = 0
            for rule in self.app_rules.values():
                with rule.lock:
                    dl_b = rule.total_dl_bytes
                    ul_b = rule.total_ul_bytes
                    blocked = rule.is_blocked
                    dl_lim = rule.dl_limit
                    ul_lim = rule.ul_limit
                    exp_at = rule.expires_at
                tot_b = dl_b + ul_b
                total_dl_all += dl_b
                total_ul_all += ul_b
                if tot_b > 0:
                    entries.append((rule.exe_name, dl_b, ul_b, tot_b, blocked, dl_lim, ul_lim, exp_at))

        grand_total = total_dl_all + total_ul_all
        self.stat_cards["total"].configure(text=self.format_bytes(grand_total))
        self.stat_cards["dl"].configure(text=self.format_bytes(total_dl_all))
        self.stat_cards["ul"].configure(text=self.format_bytes(total_ul_all))
        self.stat_cards["apps"].configure(text=f"{len(entries)} برنامج")

        if not entries:
            for w_dict in self.stats_item_widgets.values():
                w_dict["frame"].pack_forget()
            if self.stats_empty_label is None or not self.stats_empty_label.winfo_exists():
                self.stats_empty_label = ctk.CTkLabel(
                    self.stats_scroll,
                    text="لم يتم تسجيل أي استهلاك بيانات بعد في هذه الجلسة.",
                    font=ctk.CTkFont(family="Tahoma", size=13),
                    text_color="#ADB5BD",
                )
            self.stats_empty_label.pack(pady=40)
            return

        if self.stats_empty_label is not None and self.stats_empty_label.winfo_exists():
            self.stats_empty_label.pack_forget()

        entries.sort(key=lambda item: item[3], reverse=True)
        active_names = {item[0] for item in entries}
        for stale_name in list(self.stats_item_widgets.keys()):
            if stale_name not in active_names:
                self.stats_item_widgets[stale_name]["frame"].destroy()
                del self.stats_item_widgets[stale_name]

        current_selected = self.selected_exe.get()

        for idx, (exe_name, dl_b, ul_b, tot_b, blocked, dl_lim, ul_lim, exp_at) in enumerate(entries, start=1):
            share_ratio = tot_b / max(1, grand_total)
            share_pct = share_ratio * 100.0
            is_selected = exe_name == current_selected
            is_limited = (not blocked) and (dl_lim is not None or ul_lim is not None)

            if exe_name not in self.stats_item_widgets:
                item_frame = ctk.CTkFrame(self.stats_scroll, corner_radius=8)
                top_line = ctk.CTkFrame(item_frame, fg_color="transparent")
                top_line.pack(fill="x", padx=10, pady=(6, 2))

                lbl_title = ctk.CTkLabel(
                    top_line,
                    text="",
                    font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"),
                )
                lbl_title.pack(side="right")

                btn_quick_block = ctk.CTkButton(
                    top_line,
                    text="",
                    width=86,
                    height=24,
                    font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
                    command=lambda name=exe_name: self.toggle_block_from_stats(name),
                )
                btn_quick_block.pack(side="left", padx=(4, 0))

                btn_quick_50 = ctk.CTkButton(
                    top_line,
                    text="",
                    width=82,
                    height=24,
                    font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
                    command=lambda name=exe_name: self.toggle_throttle_50_from_stats(name),
                )
                btn_quick_50.pack(side="left", padx=(4, 0))

                lbl_metrics = ctk.CTkLabel(
                    top_line,
                    text="",
                    font=ctk.CTkFont(family="Tahoma", size=11, weight="bold"),
                    text_color="#4CC9F0",
                )
                lbl_metrics.pack(side="left", padx=6)

                bar = ctk.CTkProgressBar(item_frame, height=8, corner_radius=4)
                bar.pack(fill="x", padx=10, pady=(2, 8))

                for clickable in (item_frame, top_line, lbl_title, lbl_metrics, bar):
                    clickable.bind("<Button-1>", lambda e, name=exe_name: self.select_from_stats(name))

                self.stats_item_widgets[exe_name] = {
                    "frame": item_frame,
                    "title": lbl_title,
                    "btn_block": btn_quick_block,
                    "btn_50": btn_quick_50,
                    "metrics": lbl_metrics,
                    "bar": bar,
                }

            w = self.stats_item_widgets[exe_name]
            w["frame"].pack_forget()
            w["frame"].pack(fill="x", padx=6, pady=4)
            w["frame"].configure(
                fg_color="#2B3A4A" if is_selected else "#1B263B",
                border_width=1 if is_selected else 0,
                border_color="#4CC9F0",
            )

            timer_badge = ""
            if exp_at is not None and exp_at > now_ts:
                timer_badge = f" ⏱️{self.format_remaining_time(exp_at - now_ts)}"

            status_suffix = ""
            if blocked:
                status_suffix = f"  [🚫 محظور{timer_badge}]"
            elif is_limited:
                lim_disp = f"{int(dl_lim)} KB/s" if dl_lim else "مقيّد"
                status_suffix = f"  [⚡ {lim_disp}{timer_badge}]"

            w["title"].configure(
                text=f"#{idx}  {exe_name}{status_suffix}",
                text_color="#EF233C" if blocked else ("#80ED99" if is_limited else "#E0E1DD"),
            )

            w["btn_block"].configure(
                text="✅ فك الحظر" if blocked else "🚫 حظر فوري",
                fg_color="#2B9348" if blocked else "#D90429",
                hover_color="#007F5F" if blocked else "#9B2226",
            )

            w["btn_50"].configure(
                text="🔓 فك التقييد" if is_limited else "⚡ 50 KB/s",
                fg_color="#E85D04" if is_limited else "#1D3557",
                hover_color="#DC2F02" if is_limited else "#2B4C7E",
                border_width=0 if is_limited else 1,
                border_color="#4CC9F0",
            )

            w["metrics"].configure(
                text=(
                    f"الإجمالي: {self.format_bytes(tot_b)} ({share_pct:.1f}%)  |  "
                    f"⬇ {self.format_bytes(dl_b)}  |  ⬆ {self.format_bytes(ul_b)}"
                )
            )

            w["bar"].set(min(1.0, share_ratio))
            w["bar"].configure(
                progress_color="#EF233C" if share_pct >= 50 else ("#F77F00" if share_pct >= 20 else "#2B9348")
            )

    # ==========================================================
    # حظر أو تقييد تحديثات النظام وخدمات الخلفية بنقرة واحدة
    # ==========================================================
    def block_or_throttle_windows_updates(self):
        procs_list_str = "\n".join(f"• {p}" for p in BG_SYSTEM_PROCS[:5])
        choice = messagebox.askyesnocancel(
            "حظر أو تقييد تحديثات النظام وخدمات الخلفية",
            f"سيتم تطبيق القاعدة على خدمات التحديث والخلفية التالية:\n{procs_list_str}\n\n"
            "• اضغط [نعم / Yes] لـ: قطع وحظر الإنترنت نهائياً عنها.\n"
            "• اضغط [لا / No] لـ: تقييد سرعتها إلى 15 KB/s فقط (لتفادي استهلاك الباقة مع إبقاء خدمات النظام الأساسية تعمل).\n"
            "• اضغط [إلغاء / Cancel] للتراجع.",
        )
        if choice is None:
            return

        exp_at = self.get_selected_expiration_timestamp()
        with self.rules_lock:
            running_names = {
                (p.info.get("name") or "").lower()
                for p in psutil.process_iter(["name"])
            }
            for target_exe in BG_SYSTEM_PROCS:
                matched_key = None
                for existing_name in self.app_rules.keys():
                    if existing_name.lower() == target_exe.lower():
                        matched_key = existing_name
                        break

                if matched_key is None:
                    rule = ProcessLimitRule(target_exe)
                    rule.is_active_now = target_exe.lower() in running_names
                    self.app_rules[target_exe] = rule
                    matched_key = target_exe
                else:
                    rule = self.app_rules[matched_key]

                if choice is True:
                    rule.set_blocked(True, expires_at=exp_at)
                else:
                    rule.set_blocked(False)
                    rule.set_limits(15.0, 10.0, expires_at=exp_at)

        self.save_rules_to_json()
        self.search_var.set("")
        self.schedule_ui_refresh_once()
        self.select_process(BG_SYSTEM_PROCS[0])

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if exp_at is not None else ""
        if choice is True:
            self.lbl_status_bar.configure(
                text=f"تم قطع وحظر الإنترنت عن تحديثات النظام وخدمات الخلفية{timer_note}.",
                text_color="#EF233C",
            )
        else:
            self.lbl_status_bar.configure(
                text=f"تم تقييد تحديثات النظام وخدمات الخلفية إلى 15 KB/s تحميل و 10 KB/s رفع{timer_note}.",
                text_color="#80ED99",
            )

    # ==========================================================
    # تطبيق سرعة جاهزة بضغطة واحدة (50 / 150 / 500 KB/s) مع المؤقت
    # ==========================================================
    def apply_quick_preset(self, speed_kbps):
        exe_name = self.selected_exe.get()
        if not exe_name:
            self.lbl_status_bar.configure(
                text="اختر برنامجاً من القائمة أولاً ثم اضغط على زر السرعة المطلوبة.",
                text_color="#F77F00",
            )
            return

        ul_preset = max(16, int(speed_kbps // 2))
        exp_at = self.get_selected_expiration_timestamp()

        self.entry_dl.delete(0, "end")
        self.entry_dl.insert(0, str(int(speed_kbps)))
        self.entry_ul.delete(0, "end")
        self.entry_ul.insert(0, str(ul_preset))

        with self.rules_lock:
            if exe_name not in self.app_rules:
                self.app_rules[exe_name] = ProcessLimitRule(
                    exe_name, float(speed_kbps), float(ul_preset), is_blocked=False, expires_at=exp_at
                )
            else:
                self.app_rules[exe_name].set_blocked(False)
                self.app_rules[exe_name].set_limits(float(speed_kbps), float(ul_preset), expires_at=exp_at)

        self.save_rules_to_json()
        self.select_process(exe_name)
        self.schedule_ui_refresh_once()

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if exp_at is not None else ""
        self.lbl_status_bar.configure(
            text=f"تم تقييد ({exe_name}) على سرعة تحميل {int(speed_kbps)} KB/s ورفع {ul_preset} KB/s{timer_note}.",
            text_color="#80ED99",
        )

    # ==========================================================
    # إلغاء جميع القيود والحظر دفعة واحدة ومسح القواعد المحفوظة
    # ==========================================================
    def reset_all_rules(self, skip_confirm=False):
        with self.rules_lock:
            active_rules_count = sum(
                1
                for r in self.app_rules.values()
                if r.is_blocked or r.dl_limit is not None or r.ul_limit is not None
            )

        with self.quota_lock:
            panic_was_active = self.manual_panic_mode
            self.manual_panic_mode = False

        self.update_panic_button_visual()

        if active_rules_count == 0 and not panic_was_active:
            self.lbl_status_bar.configure(
                text="لا توجد أي قيود سرعة أو برامج محظورة حالياً — جميع البرامج تعمل بالسرعة الكاملة.",
                text_color="#4CC9F0",
            )
            return

        if not skip_confirm and active_rules_count > 0:
            confirmed = messagebox.askyesno(
                "تأكيد إلغاء جميع القيود والحظر",
                f"سيتم فك الحظر وإلغاء قيود السرعة عن ({active_rules_count}) برنامج وإعادة الإنترنت المفتوح للجميع.\n\nهل تريد المتابعة؟",
            )
            if not confirmed:
                return

        with self.rules_lock:
            for rule in self.app_rules.values():
                rule.clear_all_restrictions()

        self.entry_dl.delete(0, "end")
        self.entry_ul.delete(0, "end")
        self.save_rules_to_json()

        if self.selected_exe.get():
            self.select_process(self.selected_exe.get())

        self.schedule_ui_refresh_once()
        self.lbl_status_bar.configure(
            text=f"تم إلغاء جميع القيود والحظر عن ({active_rules_count}) برنامج وإعادة السرعة الكاملة.",
            text_color="#80ED99",
        )
        if skip_confirm:
            self.send_tray_notification(
                "🔓 فك جميع القيود (Ctrl+Alt+U)",
                "تم إلغاء الحظر وقيود السرعة ووضع الطوارئ عن جميع البرامج.",
            )

    # ==========================================================
    # اختيار تطبيق من الجهاز وحظر الإنترنت عنه فوراً
    # ==========================================================
    def browse_and_block_exe(self):
        if IS_MACOS:
            initial_dir = "/Applications"
            file_paths = filedialog.askopenfilenames(
                title="اختر تطبيقات macOS (.app) لحظر الإنترنت عنها مسبقاً",
                initialdir=initial_dir,
                filetypes=[("تطبيقات macOS", "*.app"), ("جميع الملفات", "*.*")],
            )
        else:
            initial_dir = os.environ.get("ProgramFiles", "C:\\")
            file_paths = filedialog.askopenfilenames(
                title="اختر ملف أو عدة ملفات EXE لحظر الإنترنت عنها مسبقاً",
                initialdir=initial_dir,
                filetypes=[("البرامج التنفيذية (EXE)", "*.exe"), ("جميع الملفات", "*.*")],
            )
        if not file_paths:
            return

        added_names = []
        last_key = None
        exp_at = self.get_selected_expiration_timestamp()

        with self.rules_lock:
            running_names = {
                (p.info.get("name") or "").lower()
                for p in psutil.process_iter(["name"])
            }
            for path in file_paths:
                exe_name = os.path.basename(path).strip()
                if IS_MACOS and exe_name.endswith(".app"):
                    exe_name = exe_name[:-4]
                if not exe_name:
                    continue

                matched_key = None
                for existing_name in self.app_rules.keys():
                    if existing_name.lower() == exe_name.lower():
                        matched_key = existing_name
                        break

                if matched_key is None:
                    new_rule = ProcessLimitRule(exe_name, is_blocked=True, expires_at=exp_at)
                    new_rule.is_active_now = exe_name.lower() in running_names
                    self.app_rules[exe_name] = new_rule
                    matched_key = exe_name
                else:
                    self.app_rules[matched_key].set_blocked(True, expires_at=exp_at)

                added_names.append(matched_key)
                last_key = matched_key

        if not added_names:
            return

        self.save_rules_to_json()
        self.search_var.set("")
        self.schedule_ui_refresh_once()
        if last_key:
            self.select_process(last_key)

        names_preview = "، ".join(added_names[:3]) + ("..." if len(added_names) > 3 else "")
        timer_note = f" لمدة ({self.timer_choice_var.get()})" if exp_at is not None else ""
        self.lbl_status_bar.configure(
            text=f"تمت إضافة وحظر الإنترنت عن ({names_preview}){timer_note}.",
            text_color="#EF233C",
        )

    def scan_active_network_apps(self):
        try:
            connections = psutil.net_connections(kind="inet")
            found_exes = set()
            for conn in connections:
                if conn.pid:
                    try:
                        name = psutil.Process(conn.pid).name()
                        if name and name.lower() not in ("system idle process", "system", "kernel_task"):
                            found_exes.add(name)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

            with self.rules_lock:
                for rule in self.app_rules.values():
                    rule.is_active_now = rule.exe_name in found_exes
                for exe_name in found_exes:
                    if exe_name not in self.app_rules:
                        new_rule = ProcessLimitRule(exe_name)
                        new_rule.is_active_now = True
                        self.app_rules[exe_name] = new_rule

            self.lbl_status_bar.configure(
                text=f"تم فحص الشبكة: يوجد {len(found_exes)} برنامج وتطبيق متصل بالإنترنت حالياً.",
                text_color="#4CC9F0",
            )
        except Exception as e:
            self.lbl_status_bar.configure(text=f"تنبيه أثناء الفحص: {e}", text_color="#F77F00")

    def apply_quota_settings(self):
        try:
            limit_val = float(self.entry_quota_gb.get().strip())
            limit_val = max(0.05, limit_val)
        except ValueError:
            limit_val = self.quota_limit_gb
            self.entry_quota_gb.delete(0, "end")
            self.entry_quota_gb.insert(0, f"{limit_val:g}")

        try:
            speed_val = float(self.entry_quota_speed.get().strip())
            speed_val = max(5.0, speed_val)
        except ValueError:
            speed_val = self.quota_throttle_kbps
            self.entry_quota_speed.delete(0, "end")
            self.entry_quota_speed.insert(0, f"{int(speed_val)}")

        with self.quota_lock:
            self.quota_enabled = self.quota_enable_var.get()
            self.quota_limit_gb = limit_val
            self.quota_throttle_kbps = speed_val
            self.global_quota_dl_bucket.update_rate(speed_val)
            self.global_quota_ul_bucket.update_rate(max(16.0, speed_val / 2.0))

            limit_bytes = int(self.quota_limit_gb * (1024**3))
            if self.quota_enabled and self.quota_used_bytes >= limit_bytes:
                self.quota_exceeded = True
            else:
                self.quota_exceeded = False
                if self.quota_used_bytes < limit_bytes * 0.85:
                    self.quota_warned_85 = False

        self.save_rules_to_json()
        state_txt = f"مفعّل ({limit_val:g} GB)" if self.quota_enabled else "متوقف"
        self.lbl_status_bar.configure(
            text=f"تم تحديث إعدادات حماية الباقة: {state_txt} | سرعة الطوارئ: {int(speed_val)} KB/s",
            text_color="#4CC9F0",
        )

    def reset_quota_counter(self):
        with self.quota_lock:
            self.quota_used_bytes = 0
            self.quota_exceeded = False
            self.quota_warned_85 = False
        self.save_rules_to_json()
        self.lbl_status_bar.configure(
            text="تم تصفير عداد استهلاك الباقة والعودة للوضع الطبيعي.",
            text_color="#80ED99",
        )

    def select_process(self, exe_name):
        self.selected_exe.set(exe_name)
        self.lbl_selected_app.configure(text=exe_name)

        with self.rules_lock:
            rule = self.app_rules.get(exe_name)

        self.entry_dl.delete(0, "end")
        self.entry_ul.delete(0, "end")

        if rule:
            if rule.dl_limit is not None:
                self.entry_dl.insert(0, str(int(rule.dl_limit)))
            if rule.ul_limit is not None:
                self.entry_ul.insert(0, str(int(rule.ul_limit)))

            if rule.is_blocked:
                self.btn_block_toggle.configure(
                    text="✅ فك الحظر (Ctrl+Alt+B)",
                    fg_color="#2B9348",
                    hover_color="#007F5F",
                )
            else:
                self.btn_block_toggle.configure(
                    text="🚫 قطع وحظر الإنترنت (Ctrl+Alt+B)",
                    fg_color="#D90429",
                    hover_color="#9B2226",
                )

        for name, widgets in self.row_widgets.items():
            bg = "#2B3A4A" if name == exe_name else "transparent"
            widgets["frame"].configure(fg_color=bg)

    def toggle_block_selected_app(self):
        exe_name = self.selected_exe.get()
        if not exe_name:
            return

        exp_at = self.get_selected_expiration_timestamp()
        with self.rules_lock:
            rule = self.app_rules.get(exe_name)
            if rule is None:
                rule = ProcessLimitRule(exe_name, is_blocked=True, expires_at=exp_at)
                self.app_rules[exe_name] = rule
                new_state = True
            else:
                new_state = not rule.is_blocked
                if new_state:
                    rule.set_blocked(True, expires_at=exp_at)
                else:
                    rule.clear_all_restrictions()

        self.save_rules_to_json()
        self.select_process(exe_name)
        self.schedule_ui_refresh_once()

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if (new_state and exp_at is not None) else ""
        if new_state:
            self.lbl_status_bar.configure(
                text=f"تم قطع وحظر الإنترنت عن ({exe_name}){timer_note}.",
                text_color="#EF233C",
            )
        else:
            self.lbl_status_bar.configure(
                text=f"تم فك الحظر وإعادة الاتصال بالإنترنت للبرنامج ({exe_name}).",
                text_color="#80ED99",
            )

    def apply_limit_to_selected(self):
        exe_name = self.selected_exe.get()
        if not exe_name:
            return

        dl_str = self.entry_dl.get().strip()
        ul_str = self.entry_ul.get().strip()

        dl_val = float(dl_str) if dl_str.isdigit() and int(dl_str) > 0 else None
        ul_val = float(ul_str) if ul_str.isdigit() and int(ul_str) > 0 else None
        exp_at = self.get_selected_expiration_timestamp() if (dl_val is not None or ul_val is not None) else None

        with self.rules_lock:
            if exe_name not in self.app_rules:
                self.app_rules[exe_name] = ProcessLimitRule(
                    exe_name, dl_val, ul_val, is_blocked=False, expires_at=exp_at
                )
            else:
                self.app_rules[exe_name].set_blocked(False)
                self.app_rules[exe_name].set_limits(dl_val, ul_val, expires_at=exp_at)

        self.save_rules_to_json()
        self.select_process(exe_name)
        self.schedule_ui_refresh_once()

        timer_note = f" لمدة ({self.timer_choice_var.get()})" if exp_at is not None else ""
        self.lbl_status_bar.configure(
            text=f"تم تطبيق وحفظ حد السرعة للبرنامج ({exe_name}){timer_note}.",
            text_color="#80ED99",
        )

    def clear_limit_for_selected(self):
        exe_name = self.selected_exe.get()
        if not exe_name:
            return
        self.entry_dl.delete(0, "end")
        self.entry_ul.delete(0, "end")
        with self.rules_lock:
            if exe_name in self.app_rules:
                self.app_rules[exe_name].clear_all_restrictions()

        self.save_rules_to_json()
        self.select_process(exe_name)
        self.schedule_ui_refresh_once()
        self.lbl_status_bar.configure(
            text=f"البرنامج ({exe_name}) يعمل الآن بالسرعة الكاملة دون حظر أو تقييد.",
            text_color="#4CC9F0",
        )

    def reset_all_stats(self):
        with self.rules_lock:
            for rule in self.app_rules.values():
                with rule.lock:
                    rule.total_dl_bytes = 0
                    rule.total_ul_bytes = 0
                    rule.prev_dl_bytes = 0
                    rule.prev_ul_bytes = 0

    def update_port_mappings_worker(self):
        pid_name_cache = {}
        while self.is_running:
            new_map = {}
            active_exes = set()
            try:
                connections = psutil.net_connections(kind="inet")
                for conn in connections:
                    if not conn.laddr or not conn.pid:
                        continue
                    pid = conn.pid
                    if pid not in pid_name_cache:
                        try:
                            pid_name_cache[pid] = psutil.Process(pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pid_name_cache[pid] = f"PID_{pid}"

                    exe_name = pid_name_cache[pid]
                    if exe_name.lower() in ("system idle process", "system", "kernel_task"):
                        continue

                    active_exes.add(exe_name)
                    proto = "TCP" if conn.type == 1 else "UDP"
                    new_map[(proto, conn.laddr.port)] = exe_name

                with self.port_map_lock:
                    self.port_to_exe = new_map

                with self.rules_lock:
                    for rule in self.app_rules.values():
                        rule.is_active_now = rule.exe_name in active_exes
                    for exe_name in active_exes:
                        if exe_name not in self.app_rules:
                            r = ProcessLimitRule(exe_name)
                            r.is_active_now = True
                            self.app_rules[exe_name] = r

                if len(pid_name_cache) > 500:
                    active_pids = set(psutil.pids())
                    pid_name_cache = {k: v for k, v in pid_name_cache.items() if k in active_pids}
            except Exception:
                pass
            time.sleep(0.7)

    # ==========================================================
    # محرك macOS المدمج (pfctl + dnctl Dummynet)
    # ==========================================================
    def _macos_pf_engine_worker(self):
        anchor_name = "com.apple/netlimiterpro"
        pf_conf_path = os.path.join(tempfile.gettempdir(), "nl_mac_pf.conf")
        last_applied_sig = None

        try:
            subprocess.run(["pfctl", "-e"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

        while self.is_running:
            try:
                with self.port_map_lock:
                    port_map_copy = dict(self.port_to_exe)

                with self.rules_lock:
                    rules_copy = {
                        k.lower(): (r.is_blocked, r.dl_limit, r.ul_limit)
                        for k, r in self.app_rules.items()
                        if r.is_blocked or r.dl_limit is not None or r.ul_limit is not None
                    }

                with self.quota_lock:
                    panic_active = self.manual_panic_mode or self.quota_exceeded
                    panic_kbps = int(self.quota_throttle_kbps)

                blocked_tcp_ports = []
                blocked_udp_ports = []
                throttled_rules = []

                for (proto, lport), app_name in port_map_copy.items():
                    r_info = rules_copy.get(app_name.lower())
                    if r_info:
                        is_blk, dl_lim, ul_lim = r_info
                        if is_blk:
                            if proto == "TCP":
                                blocked_tcp_ports.append(str(lport))
                            else:
                                blocked_udp_ports.append(str(lport))
                        elif dl_lim or ul_lim:
                            throttled_rules.append((proto.lower(), lport, int(dl_lim or 102400), int(ul_lim or 102400)))

                sig = (tuple(sorted(blocked_tcp_ports)), tuple(sorted(blocked_udp_ports)), tuple(sorted(throttled_rules)), panic_active, panic_kbps)
                if sig != last_applied_sig:
                    pf_lines = []
                    if panic_active:
                        subprocess.run(["dnctl", "pipe", "1", "config", "bw", f"{panic_kbps}KByte/s"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        pf_lines.append("dummynet out all pipe 1")
                        pf_lines.append("dummynet in all pipe 1")

                    if blocked_tcp_ports:
                        ports_str = "{" + ", ".join(blocked_tcp_ports) + "}"
                        pf_lines.append(f"block drop out quick proto tcp from any port {ports_str} to any")
                        pf_lines.append(f"block drop in quick proto tcp from any to any port {ports_str}")
                    if blocked_udp_ports:
                        ports_str = "{" + ", ".join(blocked_udp_ports) + "}"
                        pf_lines.append(f"block drop out quick proto udp from any port {ports_str} to any")
                        pf_lines.append(f"block drop in quick proto udp from any to any port {ports_str}")

                    for idx_p, (proto_l, lport, dl_k, ul_k) in enumerate(throttled_rules, start=10):
                        pipe_in = idx_p * 2
                        pipe_out = idx_p * 2 + 1
                        subprocess.run(["dnctl", "pipe", str(pipe_in), "config", "bw", f"{dl_k}KByte/s"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        subprocess.run(["dnctl", "pipe", str(pipe_out), "config", "bw", f"{ul_k}KByte/s"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        pf_lines.append(f"dummynet in proto {proto_l} from any to any port {lport} pipe {pipe_in}")
                        pf_lines.append(f"dummynet out proto {proto_l} from any port {lport} to any pipe {pipe_out}")

                    with open(pf_conf_path, "w", encoding="utf-8") as f:
                        f.write("\n".join(pf_lines) + "\n")

                    subprocess.run(["pfctl", "-a", anchor_name, "-f", pf_conf_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    last_applied_sig = sig

                # تحديث عداد الاستهلاك التقريبي على macOS من واجهات الشبكة
                io_now = psutil.net_io_counters()
                if io_now:
                    total_now = io_now.bytes_recv + io_now.bytes_sent
                    with self.quota_lock:
                        if not hasattr(self, "_last_mac_io_bytes"):
                            self._last_mac_io_bytes = total_now
                        delta = max(0, total_now - self._last_mac_io_bytes)
                        self._last_mac_io_bytes = total_now
                        self.quota_used_bytes += delta
                        if self.quota_enabled and self.quota_used_bytes >= int(self.quota_limit_gb * (1024**3)):
                            self.quota_exceeded = True
            except Exception:
                pass
            time.sleep(1.0)

        # تنظيف قواعد pfctl عند إيقاف المحرك
        try:
            subprocess.run(["pfctl", "-a", anchor_name, "-F", "all"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    def packet_interceptor_worker(self):
        if IS_MACOS:
            self._macos_pf_engine_worker()
            return

        # أبسط فلتر قياسي مدعوم في كل إصدارات WinDivert لتجنب WinError 87 نهائياً
        filter_rule = "tcp or udp"
        try:
            with pydivert.WinDivert(filter_rule) as w:
                self.windivert_handle = w
                for packet in w:
                    if not self.is_running:
                        break

                    # تجاهل حركة الشبكة الداخلية (Loopback / LAN) داخل بايثون بأمان
                    dst_ip = getattr(packet, "dst_addr", "") or ""
                    src_ip = getattr(packet, "src_addr", "") or ""
                    if (
                        dst_ip.startswith("127.")
                        or src_ip.startswith("127.")
                        or (dst_ip.startswith("192.168.") and src_ip.startswith("192.168."))
                    ):
                        w.send(packet)
                        continue

                    pkt_len = len(packet.raw)
                    proto = "TCP" if packet.tcp else "UDP"
                    local_port = packet.dst_port if packet.is_inbound else packet.src_port

                    with self.port_map_lock:
                        exe_name = self.port_to_exe.get((proto, local_port))

                    rule = None
                    if exe_name:
                        with self.rules_lock:
                            rule = self.app_rules.get(exe_name)
                            if rule is None:
                                rule = ProcessLimitRule(exe_name)
                                rule.is_active_now = True
                                self.app_rules[exe_name] = rule

                        if rule.is_blocked:
                            continue

                    quota_active_throttle = False
                    notify_85 = False
                    notify_100 = False

                    with self.quota_lock:
                        self.quota_used_bytes += pkt_len
                        if self.manual_panic_mode:
                            quota_active_throttle = True
                        if self.quota_enabled:
                            limit_bytes = int(self.quota_limit_gb * (1024**3))
                            if self.quota_used_bytes >= limit_bytes:
                                if not self.quota_exceeded:
                                    self.quota_exceeded = True
                                    notify_100 = True
                                quota_active_throttle = True
                            elif self.quota_used_bytes >= int(limit_bytes * 0.85) and not self.quota_warned_85:
                                self.quota_warned_85 = True
                                notify_85 = True

                    if notify_85:
                        self.send_tray_notification(
                            "تنبيه استهلاك الباقة (85%)",
                            f"اقتربت من استهلاك سقف الباقة المحدد ({self.quota_limit_gb:g} GB).",
                        )
                    if notify_100:
                        self.send_tray_notification(
                            "تم الوصول لسقف الباقة (100%)",
                            f"تم تفعيل وضع الطوارئ وتقييد سرعة الجهاز إلى {int(self.quota_throttle_kbps)} KB/s تلقائياً.",
                        )

                    if quota_active_throttle:
                        if packet.is_inbound:
                            self.global_quota_dl_bucket.consume(pkt_len)
                        else:
                            self.global_quota_ul_bucket.consume(pkt_len)

                    if rule is not None:
                        rule.add_traffic(pkt_len, packet.is_inbound)
                        if not quota_active_throttle:
                            if packet.is_inbound and rule.dl_limit is not None:
                                rule.dl_bucket.consume(pkt_len)
                            elif not packet.is_inbound and rule.ul_limit is not None:
                                rule.ul_bucket.consume(pkt_len)

                    w.send(packet)
        except Exception as err:
            err_msg = str(err)
            if self.is_running:
                self.after(
                    0,
                    lambda msg=err_msg: (
                        self.btn_engine.configure(text="خطأ بالمحرك", fg_color="#D90429"),
                        self.lbl_status_bar.configure(
                            text=f"سبب توقف المحرك: {msg}",
                            text_color="#EF233C",
                        ),
                        messagebox.showerror("تفاصيل خطأ المحرك (WinDivert)", f"تعذر تشغيل محرك الشبكة:\n\n{msg}"),
                    ),
                )

    def start_engine(self):
        if self.is_running:
            return
        self.is_running = True
        self.btn_engine.configure(text="المحرك نشط ●", fg_color="#2B9348")
        self.mapper_thread = threading.Thread(target=self.update_port_mappings_worker, daemon=True)
        self.mapper_thread.start()
        self.worker_thread = threading.Thread(target=self.packet_interceptor_worker, daemon=True)
        self.worker_thread.start()

    def stop_engine(self):
        self.is_running = False
        if self.windivert_handle:
            try:
                self.windivert_handle.close()
            except Exception:
                pass
            self.windivert_handle = None
        self.btn_engine.configure(text="المحرك متوقف ○", fg_color="#D90429")

    def toggle_engine(self):
        if self.is_running:
            self.stop_engine()
        else:
            self.start_engine()

    def format_bytes(self, num_bytes):
        if num_bytes < 1024 * 1024:
            return f"{num_bytes / 1024:.1f} KB"
        elif num_bytes < 1024 * 1024 * 1024:
            return f"{num_bytes / (1024 * 1024):.2f} MB"
        return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"

    def schedule_ui_refresh_once(self):
        now_ts = time.time()
        with self.rules_lock:
            rules_snapshot = list(self.app_rules.values())

        with self.quota_lock:
            exceeded = self.quota_exceeded or self.manual_panic_mode

        query = self.search_var.get().strip().lower()
        rules_snapshot.sort(
            key=lambda r: (
                r.exe_name == self.selected_exe.get(),
                r.is_blocked,
                r.dl_limit is not None or r.ul_limit is not None,
                r.is_active_now,
                r.total_dl_bytes + r.total_ul_bytes,
            ),
            reverse=True,
        )

        visible_row_idx = 0
        for rule in rules_snapshot:
            exe = rule.exe_name
            if exe not in self.row_widgets:
                row_frame = ctk.CTkFrame(
                    self.scroll_frame,
                    corner_radius=6,
                    fg_color="#2B3A4A" if self.selected_exe.get() == exe else "transparent",
                )
                row_frame.grid_columnconfigure(0, weight=2)
                row_frame.grid_columnconfigure(1, weight=1)
                row_frame.grid_columnconfigure(2, weight=1)
                row_frame.grid_columnconfigure(3, weight=1)
                row_frame.grid_columnconfigure(4, weight=2)

                lbl_name = ctk.CTkLabel(
                    row_frame, text=exe, font=ctk.CTkFont(family="Tahoma", size=12, weight="bold"), anchor="w"
                )
                lbl_name.grid(row=0, column=0, padx=10, pady=6, sticky="w")

                lbl_dl = ctk.CTkLabel(row_frame, text="0.0 KB/s", font=ctk.CTkFont(family="Tahoma", size=12), text_color="#4CC9F0")
                lbl_dl.grid(row=0, column=1, padx=6, pady=6)

                lbl_ul = ctk.CTkLabel(row_frame, text="0.0 KB/s", font=ctk.CTkFont(family="Tahoma", size=12), text_color="#F77F00")
                lbl_ul.grid(row=0, column=2, padx=6, pady=6)

                lbl_total = ctk.CTkLabel(row_frame, text="0 KB", font=ctk.CTkFont(family="Tahoma", size=12))
                lbl_total.grid(row=0, column=3, padx=6, pady=6)

                lbl_limit = ctk.CTkLabel(row_frame, text="مفتوح", font=ctk.CTkFont(family="Tahoma", size=11), text_color="#ADB5BD")
                lbl_limit.grid(row=0, column=4, padx=6, pady=6)

                for w in (row_frame, lbl_name, lbl_dl, lbl_ul, lbl_total, lbl_limit):
                    w.bind("<Button-1>", lambda e, name=exe: self.select_process(name))

                self.row_widgets[exe] = {
                    "frame": row_frame,
                    "name": lbl_name,
                    "dl": lbl_dl,
                    "ul": lbl_ul,
                    "total": lbl_total,
                    "limit": lbl_limit,
                }

            widgets = self.row_widgets[exe]

            if query and query not in exe.lower():
                widgets["frame"].grid_forget()
                continue

            widgets["frame"].grid(row=visible_row_idx, column=0, columnspan=5, sticky="ew", pady=2)
            visible_row_idx += 1

            status_dot = "🟢 " if rule.is_active_now else "⚪ "
            widgets["name"].configure(text=f"{status_dot}{exe}")
            widgets["dl"].configure(text=f"⬇ {rule.current_dl_kbps:.1f} KB/s")
            widgets["ul"].configure(text=f"⬆ {rule.current_ul_kbps:.1f} KB/s")
            widgets["total"].configure(text=self.format_bytes(rule.total_dl_bytes + rule.total_ul_bytes))

            rem_sec = rule.get_remaining_seconds(now_ts)
            timer_suffix = f" (⏱️ {self.format_remaining_time(rem_sec)})" if rem_sec is not None else ""

            if rule.is_blocked:
                widgets["limit"].configure(text=f"🚫 محظور من الإنترنت{timer_suffix}", text_color="#EF233C")
            elif exceeded:
                widgets["limit"].configure(text="🚨 وضع الطوارئ نشط", text_color="#F77F00")
            elif rule.dl_limit is not None or rule.ul_limit is not None:
                dl_txt = f"{int(rule.dl_limit)}" if rule.dl_limit else "∞"
                ul_txt = f"{int(rule.ul_limit)}" if rule.ul_limit else "∞"
                widgets["limit"].configure(text=f"⬇{dl_txt} / ⬆{ul_txt} KB/s{timer_suffix}", text_color="#80ED99")
            else:
                widgets["limit"].configure(text="مسموح (سرعة كاملة)", text_color="#ADB5BD")

    def schedule_ui_refresh(self):
        self.check_expired_timers()

        now = time.time()
        if now - self.last_quota_save_time >= 15.0:
            self.last_quota_save_time = now
            threading.Thread(target=self.save_rules_to_json, daemon=True).start()

        with self.rules_lock:
            rules_snapshot = list(self.app_rules.values())

        for rule in rules_snapshot:
            rule.calculate_speed()

        if self.is_window_visible:
            with self.quota_lock:
                used_gb = self.quota_used_bytes / (1024**3)
                limit_gb = self.quota_limit_gb
                enabled = self.quota_enabled
                exceeded = self.quota_exceeded
                panic_on = self.manual_panic_mode
                panic_kbps = int(self.quota_throttle_kbps)

            ratio = min(1.0, used_gb / max(0.01, limit_gb))
            pct = (used_gb / max(0.01, limit_gb)) * 100.0
            self.quota_progress.set(ratio)

            if panic_on:
                self.quota_progress.configure(progress_color="#D90429")
                self.lbl_quota_status.configure(
                    text=f"🚨 وضع الطوارئ الفوري نشط! سرعة الجهاز بالكامل: {panic_kbps} KB/s | المسحوب: {used_gb:.2f} GB",
                    text_color="#EF233C",
                )
            elif not enabled:
                self.quota_progress.configure(progress_color="#6C757D")
                self.lbl_quota_status.configure(
                    text=f"السقف متوقف | المسحوب: {used_gb:.2f} GB",
                    text_color="#ADB5BD",
                )
            elif exceeded:
                self.quota_progress.configure(progress_color="#D90429")
                self.lbl_quota_status.configure(
                    text=f"تم تجاوز السقف! ({used_gb:.2f} / {limit_gb:g} GB) - وضع الطوارئ نشط",
                    text_color="#EF233C",
                )
            elif pct >= 85.0:
                self.quota_progress.configure(progress_color="#F77F00")
                self.lbl_quota_status.configure(
                    text=f"تحذير: {used_gb:.2f} GB / {limit_gb:g} GB ({pct:.1f}%)",
                    text_color="#F77F00",
                )
            else:
                self.quota_progress.configure(progress_color="#2B9348")
                self.lbl_quota_status.configure(
                    text=f"المستهلك: {used_gb:.2f} GB / {limit_gb:g} GB ({pct:.1f}%)",
                    text_color="#80ED99",
                )

            self.schedule_ui_refresh_once()

        if self.stats_window is not None and self.stats_window.winfo_exists():
            self.populate_statistics_window()

        self.after(1000, self.schedule_ui_refresh)


if __name__ == "__main__":
    app = PerAppNetController()
    app.protocol("WM_DELETE_WINDOW", app.hide_to_tray)
    app.mainloop()