#!/usr/bin/env python3
"""APK Package Query Analyzer — Privacy research tool.

Decompiles Android APKs and analyzes:
  Layer 1: How apps query installed packages (manifest)
  Layer 2: What code actually calls enumeration APIs
  Layer 3: Which SDKs perform collection
  Layer 4: Full privacy signal profiling (WiFi, contacts, SMS, device IDs, etc.)
  Layer 5: Business logic & dark patterns (A/B testing, surge pricing, urgency, retargeting)

Usage:
    python3 analyze_apks.py ./apks/
    python3 analyze_apks.py ./apks/ --output ./output/results.csv
"""

import argparse
import csv
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path


# --- Constants ---

KNOWN_SDKS = {
    "com.appsflyer": "AppsFlyer",
    "com.clevertap": "CleverTap",
    "com.moengage": "MoEngage",
    "com.google.firebase.analytics": "Firebase Analytics",
    "com.adjust.sdk": "Adjust",
    "com.branch.referral": "Branch",
    "io.sentry": "Sentry",
    "com.mixpanel": "Mixpanel",
    "com.amplitude": "Amplitude",
    "com.facebook.appevents": "Facebook SDK",
    "com.comscore": "comScore",
    "com.flurry": "Flurry",
    "com.newrelic": "New Relic",
    "com.crashlytics": "Crashlytics",
    "com.segment": "Segment",
    "ly.count": "Countly",
    "com.braze": "Braze",
    "com.urbanairship": "Airship",
    "com.onesignal": "OneSignal",
}

ANDROID_NS = "http://schemas.android.com/apk/res/android"

PACKAGE_ENUM_PATTERNS = [
    re.compile(r"getInstalledPackages", re.IGNORECASE),
    re.compile(r"getInstalledApplications", re.IGNORECASE),
    re.compile(r"queryIntentActivities", re.IGNORECASE),
]

URL_PATTERN = re.compile(r'https?://[^\s"\'<>\\]+')

EXFIL_INDICATORS = [
    re.compile(r"toJson|JSONObject|JSONArray|Gson|serialize", re.IGNORECASE),
    re.compile(r"HttpURLConnection|OkHttpClient|Retrofit|HttpPost|HttpClient", re.IGNORECASE),
]

# --- Layer 4 Constants ---

PRIVACY_PERMISSION_MAP = {
    "network_profiling": [
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_WIFI_STATE",
        "android.permission.ACCESS_NETWORK_STATE",
    ],
    "location_tracking": [
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    ],
    "contact_harvesting": [
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
    ],
    "sms_access": [
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    ],
    "call_log_access": [
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
    ],
    "device_fingerprinting": [
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
    ],
    "bluetooth_scanning": [
        "android.permission.BLUETOOTH",
        "android.permission.BLUETOOTH_ADMIN",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.NEARBY_WIFI_DEVICES",
    ],
    "calendar_access": [
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
    ],
    "camera_mic": [
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
    ],
    "storage_access": [
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
    ],
    "ui_manipulation": [
        "android.permission.SYSTEM_ALERT_WINDOW",
    ],
}

PRIVACY_CODE_PATTERNS = {
    "wifi_ssid_collection": [
        re.compile(r"getConnectionInfo|getSSID|getBSSID|WifiInfo", re.IGNORECASE),
        re.compile(r"WifiManager", re.IGNORECASE),
    ],
    "contact_reading": [
        re.compile(r"ContactsContract|ContactsProvider", re.IGNORECASE),
        re.compile(r"content://com\.android\.contacts", re.IGNORECASE),
    ],
    "sms_reading": [
        re.compile(r"Telephony\.Sms|SmsMessage|content://sms", re.IGNORECASE),
        re.compile(r"SmsRetriever|SMS_RECEIVED", re.IGNORECASE),
    ],
    "call_log_reading": [
        re.compile(r"CallLog\.Calls|content://call_log", re.IGNORECASE),
    ],
    "device_id_collection": [
        re.compile(r"getDeviceId|getImei|getSubscriberId|getMeid", re.IGNORECASE),
        re.compile(r"Settings\.Secure.*ANDROID_ID|ANDROID_ID", re.IGNORECASE),
        re.compile(r"getAdvertisingIdInfo|AdvertisingIdClient", re.IGNORECASE),
        re.compile(r"Build\.SERIAL|Build\.FINGERPRINT", re.IGNORECASE),
    ],
    "bluetooth_scanning": [
        re.compile(r"BluetoothAdapter|getBondedDevices|startDiscovery", re.IGNORECASE),
        re.compile(r"BluetoothLeScanner|startScan", re.IGNORECASE),
    ],
    "location_collection": [
        re.compile(r"LocationManager|requestLocationUpdates", re.IGNORECASE),
        re.compile(r"FusedLocationProviderClient|getLastLocation", re.IGNORECASE),
        re.compile(r"Geocoder|getFromLocation", re.IGNORECASE),
    ],
    "calendar_reading": [
        re.compile(r"CalendarContract|content://com\.android\.calendar", re.IGNORECASE),
    ],
    "clipboard_access": [
        re.compile(r"ClipboardManager|getPrimaryClip|setPrimaryClip", re.IGNORECASE),
    ],
    "accessibility_abuse": [
        re.compile(r"AccessibilityService|AccessibilityEvent|onAccessibilityEvent", re.IGNORECASE),
    ],
    "screen_capture": [
        re.compile(r"MediaProjection|createScreenCaptureIntent|createVirtualDisplay", re.IGNORECASE),
    ],
}

# Android runtime (dangerous) permissions — these require a user popup to grant.
# Everything else is install-time (granted automatically, no prompt).
# Source: https://developer.android.com/reference/android/Manifest.permission
RUNTIME_PERMISSIONS = {
    # Calendar
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    # Call logs
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    # Camera
    "android.permission.CAMERA",
    # Contacts
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    # Location
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    # Microphone
    "android.permission.RECORD_AUDIO",
    # Phone
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.ACCEPT_HANDOVER",
    # Sensors
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    # SMS
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    # Storage
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_MEDIA_LOCATION",
    # Bluetooth (Android 12+)
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    # Nearby devices
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
    # Notifications (Android 13+)
    "android.permission.POST_NOTIFICATIONS",
}

MAX_EVIDENCE_PER_PATTERN = 5  # Cap evidence snippets per pattern to keep files readable
CONTEXT_LINES = 20  # Fallback lines of context if method detection fails
MAX_METHOD_LINES = 150  # Cap method extraction to avoid dumping entire classes


def _find_method_bounds(lines, match_line_idx):
    """Find the enclosing Java method for a matched line.
    Returns (start, end) line indices, or None if not found."""
    # Java method signature pattern: access modifier + optional static/final + return type + name(
    method_sig_re = re.compile(
        r'^\s*(public|private|protected|static|final|synchronized|abstract|native|'
        r'void|int|long|boolean|String|List|Map|Set|Object|byte|char|short|float|double|'
        r'@\w+)\s+'
    )
    open_brace_re = re.compile(r'\{\s*$')

    # Scan upward to find method signature
    method_start = None
    for i in range(match_line_idx, max(-1, match_line_idx - 200), -1):
        line = lines[i].strip()
        # Look for a line that looks like a method/constructor declaration with {
        if method_sig_re.match(lines[i]) or line.startswith('@Override'):
            # Check this line or next few lines for opening brace
            for j in range(i, min(len(lines), i + 4)):
                if '{' in lines[j]:
                    method_start = i
                    break
            if method_start is not None:
                break
        # Stop if we hit a class declaration or another closing brace at column 4
        if line.startswith('class ') or line.startswith('public class') or line.startswith('interface '):
            break

    if method_start is None:
        return None

    # Now find the closing brace by tracking brace depth from method_start
    depth = 0
    started = False
    for i in range(method_start, min(len(lines), method_start + 500)):
        for ch in lines[i]:
            if ch == '{':
                depth += 1
                started = True
            elif ch == '}':
                depth -= 1
        if started and depth <= 0:
            method_end = i
            # Cap the method length
            if method_end - method_start > MAX_METHOD_LINES:
                return None  # Too long, fall back to context lines
            return (method_start, method_end)

    return None


def _make_snippet(lines, match_line_idx, context=CONTEXT_LINES):
    """Build a code snippet around a matched line.
    Tries to extract the full enclosing method first; falls back to fixed context."""
    bounds = _find_method_bounds(lines, match_line_idx)
    if bounds:
        start, end = bounds
    else:
        start = max(0, match_line_idx - context)
        end = min(len(lines), match_line_idx + context + 1) - 1

    snippet_lines = []
    for i in range(start, end + 1):
        marker = "|>" if i == match_line_idx else "|"
        snippet_lines.append(f"  {marker} {i+1:>5}: {lines[i].rstrip()}")
    return "\n".join(snippet_lines)


def _rel_path(filepath, jadx_dir):
    """Make a path relative to jadx output for readability."""
    if jadx_dir and filepath.startswith(jadx_dir):
        return filepath[len(jadx_dir) + 1:]
    return filepath


WORK_APP_PACKAGES = [
    "com.Slack", "com.slack", "com.microsoft.teams",
    "us.zoom.videomeetings", "com.google.android.apps.meetings",
    "com.cisco.webex.meetings", "com.microsoft.office.outlook",
    "com.google.android.apps.docs", "com.atlassian.android.jira.core",
    "com.github.android", "com.notion.id", "com.figma.mirror",
    "com.asana.app", "com.monday.monday", "com.clickup.mobile",
    "com.basecamp.bc3", "com.discord", "com.linkedin.android",
]

LENDING_APP_PACKAGES = [
    "com.kreditbee.android", "com.moneytap.app", "com.cashe",
    "com.lendingkart", "com.earlysal", "com.mobikwik_new",
    "com.paytm.android", "com.phonepe.app",
    "com.google.android.apps.nbu.paisa.user", "com.bajajfinserv.cp",
    "com.indiabulls", "com.slice", "com.rupeeredee",
    "com.indialends", "com.navi.android", "com.jupiter.money",
]

ECOMMERCE_APP_PACKAGES = [
    "com.flipkart.android", "in.amazon.mShop.android.shopping",
    "com.meesho.supply", "com.myntra.android", "in.swiggy.android",
    "com.application.zomato", "com.grofers.customerapp",
    "com.zeptoconsumerapp", "com.bigbasket.mobileapp",
    "com.olacabs.customer", "com.ubercab", "com.rapido.passenger",
    "com.makemytrip", "com.nextbillion.groww", "com.zerodha.kite3",
]

# --- Layer 5 Constants ---

# 5a: A/B testing & feature flag SDKs (directory prefixes)
AB_TEST_SDKS = {
    "com.google.firebase.remoteconfig": "Firebase Remote Config",
    "com.optimizely": "Optimizely",
    "io.launchdarkly": "LaunchDarkly",
    "io.split": "Split.io",
    "com.unleash": "Unleash",
    "com.statsig": "Statsig",
    "com.apptimize": "Apptimize",
    "com.abtasty": "AB Tasty",
}

# 5a: A/B testing code patterns (for custom implementations)
AB_TEST_CODE_PATTERNS = [
    re.compile(r"FirebaseRemoteConfig|RemoteConfig\.getInstance|fetchAndActivate", re.IGNORECASE),
    re.compile(r"isFeatureEnabled|getFeatureFlag|featureFlag", re.IGNORECASE),
    re.compile(r"getVariant|abTest|abExperiment|experimentGroup", re.IGNORECASE),
    re.compile(r"isExperimentEnabled|getExperiment|experimentId", re.IGNORECASE),
    re.compile(r"splitClient|getTreatment", re.IGNORECASE),
]

# 5b: Context signals bundled with API calls
# Network state checked near pricing/cart/API code
CONTEXT_SIGNAL_PATTERNS = {
    "network_state_in_api": [
        re.compile(r"(ConnectivityManager|NetworkInfo|isConnected|getActiveNetwork).{0,500}(price|cart|offer|api|request|endpoint)", re.DOTALL),
        re.compile(r"(price|cart|offer|checkout).{0,500}(ConnectivityManager|NetworkInfo|isConnected|networkType)", re.DOTALL),
    ],
    "battery_state_in_api": [
        re.compile(r"(BatteryManager|getBatteryLevel|BATTERY_STATUS).{0,500}(price|cart|offer|api|request)", re.DOTALL),
        re.compile(r"(batteryLevel|batteryPercent|battery_level).{0,300}(request|param|header|body|payload)", re.DOTALL),
    ],
    "device_info_in_headers": [
        re.compile(r"(Build\.MODEL|Build\.MANUFACTURER|Build\.DEVICE).{0,300}(addHeader|header|param|request)", re.DOTALL),
        re.compile(r"(header|param).{0,200}(deviceModel|deviceName|manufacturer|device_type)", re.DOTALL),
    ],
    "time_based_logic": [
        re.compile(r"(currentHour|hourOfDay|Calendar\.HOUR).{0,300}(price|surge|fare|offer|discount|multiplier)", re.DOTALL),
        re.compile(r"(peakHour|offPeak|nightCharge|lateNight|rushHour)", re.IGNORECASE),
    ],
}

# 5c: Dark pattern detection
DARK_PATTERN_PATTERNS = {
    "fake_urgency_timer": [
        re.compile(r"CountDownTimer.{0,300}(cart|checkout|offer|deal|price|book)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(cart|checkout|offer|deal|book).{0,300}CountDownTimer", re.DOTALL | re.IGNORECASE),
        re.compile(r"(timer|countdown|timeLeft|expiresIn).{0,200}(offer|deal|discount|price|cart)", re.DOTALL | re.IGNORECASE),
    ],
    "fake_scarcity": [
        re.compile(r'"only \d+ left"|"selling fast"|"limited stock"|"almost gone"|"hurry"', re.IGNORECASE),
        re.compile(r"(itemsLeft|stockLeft|seatsLeft|only_\d+_left|limited_stock|selling_fast)", re.IGNORECASE),
        re.compile(r'"\d+ people (viewing|looking|watching)"|"in \d+ carts"', re.IGNORECASE),
        re.compile(r"(viewerCount|peopleViewing|watchingNow|liveDemand)", re.IGNORECASE),
    ],
    "confirm_shaming": [
        re.compile(r'"no.{0,10}(thanks|i don.t|not interested|miss out|skip)"|"maybe later"', re.IGNORECASE),
        re.compile(r'"i.ll pay (full|more|extra)"|"i don.t (want|need) (savings|discount)"', re.IGNORECASE),
    ],
    "exit_interception": [
        re.compile(r"onBackPressed.{0,500}(dialog|alert|popup|offer|discount|cart)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(exitDialog|exitPopup|exitOffer|leavePageDialog|abandonCart)", re.IGNORECASE),
        re.compile(r"(are you sure|don.t leave|wait.{0,10}before you go|leaving so soon)", re.IGNORECASE),
    ],
    "forced_continuity": [
        re.compile(r"(autoRenew|auto_renew|recurring_payment|subscription).{0,300}(enable|true|default)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(freeTrialEnd|trialExpir).{0,200}(charge|bill|payment|convert)", re.DOTALL | re.IGNORECASE),
    ],
    "nagging_permission": [
        # Tracking denial state in persistent storage (SharedPreferences, DB) to re-prompt later
        re.compile(r"(SharedPreferences|putBoolean|putInt|putString).{0,200}(permission.{0,30}denied|denied.{0,30}permission|permission.{0,30}count|ask.{0,20}count)", re.DOTALL | re.IGNORECASE),
        # Custom rationale/denial dialogs (not the system popup — app-built UI to pressure user)
        re.compile(r"(showPermissionDeniedDialog|ShowPermissionDeniedDialog|showRationale.*Dialog|permissionRationale.*BottomSheet|PermissionDeniedText)", re.IGNORECASE),
        # Tracking which permissions were previously denied to retry strategically
        re.compile(r"(denied_previously|DENIED_PREVIOUSLY|deniedBefore|permissionDeniedPreviously|DENIED_AFTER_PROMPT)", re.IGNORECASE),
        # Configurable permission prompt systems (title, message, icon = custom nag dialog infrastructure)
        re.compile(r"(PermissionConfig|NotificationPermissionConfig|PermissionPromptConfig).{0,300}(dialogTitle|dialogIcon|message|enabled)", re.DOTALL | re.IGNORECASE),
        # Redirecting to system Settings after denial (bypassing Android's "don't ask again")
        re.compile(r"(NEVER_ASK_AGAIN|never_ask_again).{0,300}(ACTION_APPLICATION_DETAILS_SETTINGS|startActivity|openSettings|goToSettings)", re.DOTALL | re.IGNORECASE),
    ],
}

# 5d: Notification retargeting patterns
RETARGETING_PATTERNS = {
    "cart_abandonment": [
        re.compile(r"(cart|basket|checkout).{0,500}(AlarmManager|WorkManager|scheduleNotification|setExact|schedule)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(abandonCart|cartAbandoned|cart_abandon|incompleteOrder)", re.IGNORECASE),
        re.compile(r"(reminderNotification|cartReminder|checkout_reminder)", re.IGNORECASE),
    ],
    "uninstall_tracking": [
        re.compile(r"PACKAGE_REMOVED|PACKAGE_FULLY_REMOVED|MY_PACKAGE_REPLACED", re.IGNORECASE),
        re.compile(r"(uninstallTrack|appUninstall|trackUninstall)", re.IGNORECASE),
    ],
    "re_engagement": [
        re.compile(r"(lastOpenTime|lastActive|inactiveDays|daysSinceLastVisit)", re.IGNORECASE),
        re.compile(r"(winbackNotification|re_engage|dormant_user|churn_risk|lapsed_user)", re.IGNORECASE),
        re.compile(r"(inactiveUser|userInactive).{0,300}(notification|push|message|schedule)", re.DOTALL | re.IGNORECASE),
    ],
    "location_triggered": [
        re.compile(r"(Geofence|geofencing|addGeofence).{0,300}(notification|trigger|alert)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(enterRegion|exitRegion|dwellTime).{0,200}(notify|push|offer)", re.DOTALL | re.IGNORECASE),
    ],
}

# 5e: Pricing-adjacent code patterns
PRICING_PATTERNS = {
    "surge_dynamic_pricing": [
        re.compile(r"(surgeMultiplier|surge_multiplier|surgeFactor|surgePrice|demandMultiplier)", re.IGNORECASE),
        re.compile(r"(dynamicPrice|dynamic_pricing|dynamicFare|pricingEngine)", re.IGNORECASE),
        re.compile(r"(peakPricing|peak_charge|demandFactor|demand_factor|supplyDemand)", re.IGNORECASE),
        re.compile(r"(priceMultiplier|price_multiplier|fareMultiplier|rateMultiplier)", re.IGNORECASE),
    ],
    "personalized_pricing": [
        re.compile(r"(personalizedPrice|personalized_price|userPrice|segmentPrice)", re.IGNORECASE),
        re.compile(r"(priceForUser|priceBySegment|userSpecificPrice|tailoredPrice)", re.IGNORECASE),
        re.compile(r"(originalPrice|strikePrice).{0,100}(discountedPrice|finalPrice|displayPrice)", re.DOTALL | re.IGNORECASE),
    ],
    "price_anchoring": [
        re.compile(r"(strikethrough|originalPrice|wasPrice|mrp|listPrice).{0,200}(offerPrice|salePrice|ourPrice|youPay)", re.DOTALL | re.IGNORECASE),
        re.compile(r"(youSave|savings|discount).{0,100}(percent|amount|value)", re.DOTALL | re.IGNORECASE),
    ],
}


# --- Helpers ---

def run_cmd(cmd, timeout=300):
    """Run a shell command, return (success, stdout)."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.returncode == 0, result.stdout
    except subprocess.TimeoutExpired:
        print(f"  [WARN] Command timed out: {' '.join(cmd[:3])}...")
        return False, ""
    except FileNotFoundError:
        print(f"  [ERROR] Command not found: {cmd[0]}")
        return False, ""


def check_prerequisites():
    """Verify apktool and jadx are installed."""
    missing = []
    for tool in ["apktool", "jadx"]:
        if shutil.which(tool) is None:
            missing.append(tool)
    if missing:
        print(f"ERROR: Missing tools: {', '.join(missing)}")
        print("Install with: brew install apktool jadx")
        sys.exit(1)


# --- Layer 1: Manifest Analysis ---

def decode_manifest(apk_path, work_dir):
    """Use apktool to decode the APK and return path to decoded dir."""
    out_dir = os.path.join(work_dir, "apktool_out")
    ok, _ = run_cmd(["apktool", "d", "-f", "-s", "-o", out_dir, str(apk_path)])
    if not ok:
        return None
    return out_dir


def analyze_manifest(decoded_dir):
    """Parse AndroidManifest.xml and extract query method + metadata."""
    manifest_path = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.exists(manifest_path):
        return None

    try:
        tree = ET.parse(manifest_path)
    except ET.ParseError:
        return None

    root = tree.getroot()
    package_name = root.get("package", "unknown")

    app_elem = root.find("application")
    app_label = ""
    if app_elem is not None:
        app_label = app_elem.get(f"{{{ANDROID_NS}}}label", "")

    uses_sdk = root.find("uses-sdk")
    target_sdk = ""
    if uses_sdk is not None:
        target_sdk = uses_sdk.get(f"{{{ANDROID_NS}}}targetSdkVersion", "")

    permissions = []
    for perm in root.findall("uses-permission"):
        name = perm.get(f"{{{ANDROID_NS}}}name", "")
        if name:
            permissions.append(name)

    has_query_all = "android.permission.QUERY_ALL_PACKAGES" in permissions
    queries_elem = root.find("queries")

    query_method = "None"
    method_detail = ""
    queried_packages = []

    if has_query_all:
        query_method = "Method 1"
        method_detail = "QUERY_ALL_PACKAGES permission"
    elif queries_elem is not None:
        pkg_entries = queries_elem.findall("package")
        pkg_names = [p.get(f"{{{ANDROID_NS}}}name", "") for p in pkg_entries]
        pkg_names = [n for n in pkg_names if n]

        intent_entries = queries_elem.findall("intent")
        broad_intents = []
        for intent in intent_entries:
            action = intent.find("action")
            if action is not None:
                action_name = action.get(f"{{{ANDROID_NS}}}name", "")
                if action_name:
                    broad_intents.append(action_name)

        if pkg_names and not broad_intents:
            query_method = "Method 2"
            method_detail = f"{len(pkg_names)} specific packages queried"
            queried_packages = pkg_names
        elif broad_intents and not pkg_names:
            query_method = "Method 3"
            method_detail = f"Broad intents: {', '.join(broad_intents[:5])}"
        elif pkg_names and broad_intents:
            query_method = "Method 2+3"
            method_detail = f"{len(pkg_names)} packages + broad intents: {', '.join(broad_intents[:3])}"
            queried_packages = pkg_names
        else:
            providers = queries_elem.findall("provider")
            if providers:
                query_method = "None (providers only)"
                method_detail = f"{len(providers)} content provider queries"

    has_accessibility = False
    if app_elem is not None:
        for service in app_elem.findall("service"):
            intent_filter = service.find("intent-filter")
            if intent_filter is not None:
                for action in intent_filter.findall("action"):
                    aname = action.get(f"{{{ANDROID_NS}}}name", "")
                    if "BIND_ACCESSIBILITY_SERVICE" in aname:
                        has_accessibility = True

    # Count all broad intents across all <queries> blocks
    num_intents = 0
    for q in root.findall("queries"):
        num_intents += len(q.findall("intent"))

    return {
        "package_name": package_name, "app_label": app_label,
        "target_sdk": target_sdk, "permissions": permissions,
        "query_method": query_method, "method_detail": method_detail,
        "queried_packages": queried_packages,
        "num_declared_intents": num_intents,
        "has_accessibility_service": has_accessibility,
    }


def collect_manifest_findings(decoded_dir, manifest_data):
    """Extract detailed manifest findings for the findings file."""
    findings = {
        "permissions_by_risk": {},  # {category: [perms]}
        "other_permissions": [],
        "queried_packages": [],
        "declared_intents": [],
        "raw_queries_xml": "",
    }
    if not manifest_data:
        return findings

    # Categorise permissions
    all_risk_perms = set()
    for category, perms in PRIVACY_PERMISSION_MAP.items():
        matched = [p for p in manifest_data["permissions"] if p in perms]
        if matched:
            findings["permissions_by_risk"][category] = matched
            all_risk_perms.update(matched)
    findings["other_permissions"] = [p for p in manifest_data["permissions"] if p not in all_risk_perms]

    findings["queried_packages"] = manifest_data.get("queried_packages", [])

    # Extract intents from <queries> in raw XML for full detail
    manifest_path = os.path.join(decoded_dir, "AndroidManifest.xml")
    if os.path.exists(manifest_path):
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            for queries_elem in root.findall("queries"):
                # Packages
                for pkg in queries_elem.findall("package"):
                    name = pkg.get(f"{{{ANDROID_NS}}}name", "")
                    if name and name not in findings["queried_packages"]:
                        findings["queried_packages"].append(name)
                # Intents
                for intent in queries_elem.findall("intent"):
                    parts = []
                    action = intent.find("action")
                    if action is not None:
                        parts.append(action.get(f"{{{ANDROID_NS}}}name", ""))
                    for cat in intent.findall("category"):
                        parts.append(f"category={cat.get(f'{{{ANDROID_NS}}}name', '')}")
                    for data in intent.findall("data"):
                        data_parts = []
                        for attr in ["scheme", "host", "path", "pathPattern", "mimeType"]:
                            val = data.get(f"{{{ANDROID_NS}}}{attr}", "")
                            if val:
                                data_parts.append(f"{attr}={val}")
                        if data_parts:
                            parts.append(f"data({', '.join(data_parts)})")
                    findings["declared_intents"].append(" | ".join(parts))
        except ET.ParseError:
            pass

        # Also grab raw <queries> XML block
        try:
            with open(manifest_path, "r", errors="ignore") as f:
                content = f.read()
            import re as _re
            blocks = _re.findall(r"<queries>.*?</queries>", content, _re.DOTALL)
            findings["raw_queries_xml"] = "\n".join(blocks)
        except OSError:
            pass

    return findings


# --- Layer 2: Code Analysis ---

def decompile_code(apk_path, work_dir):
    """Use jadx to decompile APK to Java source. Returns source dir.

    Strategy:
      1. Try jadx with 4GB heap (via JAVA_OPTS), single thread.
      2. If that fails, retry with --show-bad-code which outputs partial/broken
         Java instead of failing — still good enough for regex pattern matching.

    Note: jadx 1.5.x does not have --memory-budget. Memory is set via JAVA_OPTS.
    jadx exit code 1 with "finished with errors" is normal (obfuscated classes) —
    we check for output files rather than relying on exit code alone.
    """
    out_dir = os.path.join(work_dir, "jadx_out")
    env = os.environ.copy()
    env["JAVA_OPTS"] = "-Xmx4g"

    # Attempt 1: Normal decompile with more memory
    try:
        result = subprocess.run(
            ["jadx", "--no-res", "--no-debug-info",
             "-j", "1", "-d", out_dir, str(apk_path)],
            capture_output=True, text=True, timeout=600, env=env,
        )
        # jadx returns 1 even on partial success ("finished with errors")
        # Check if it actually produced output files
        sources_dir = os.path.join(out_dir, "sources")
        if os.path.isdir(sources_dir) and os.listdir(sources_dir):
            return out_dir
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # Attempt 2: Retry with --show-bad-code (partial output instead of failure)
    print("  [WARN] jadx attempt 1 produced no output, retrying with --show-bad-code...")
    shutil.rmtree(out_dir, ignore_errors=True)
    try:
        result = subprocess.run(
            ["jadx", "--no-res", "--no-debug-info", "--show-bad-code",
             "-j", "1", "-d", out_dir, str(apk_path)],
            capture_output=True, text=True, timeout=600, env=env,
        )
        sources_dir = os.path.join(out_dir, "sources")
        if os.path.isdir(sources_dir) and os.listdir(sources_dir):
            return out_dir
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return None


def collect_java_files(jadx_dir):
    """Collect all .java file paths from decompiled source."""
    java_files = []
    if not jadx_dir or not os.path.isdir(jadx_dir):
        return java_files
    for dirpath, _, filenames in os.walk(jadx_dir):
        for f in filenames:
            if f.endswith(".java"):
                java_files.append(os.path.join(dirpath, f))
    return java_files


def search_code_patterns(jadx_dir, java_files):
    """Search decompiled code for package enumeration calls and context."""
    results = {
        "uses_getInstalledPackages": False,
        "uses_getInstalledApplications": False,
        "uses_queryIntentActivities": False,
        "exfiltration_pattern_detected": False,
        "destination_urls": [],
    }
    if not java_files:
        return results

    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue

        content = "".join(lines)

        if "getInstalledPackages" in content:
            results["uses_getInstalledPackages"] = True
        if "getInstalledApplications" in content:
            results["uses_getInstalledApplications"] = True
        if "queryIntentActivities" in content:
            results["uses_queryIntentActivities"] = True

        has_enum_call = any(p.search(content) for p in PACKAGE_ENUM_PATTERNS)
        if not has_enum_call:
            continue

        has_serialization = EXFIL_INDICATORS[0].search(content) is not None
        has_http = EXFIL_INDICATORS[1].search(content) is not None
        if has_serialization and has_http:
            results["exfiltration_pattern_detected"] = True

        for i, line in enumerate(lines):
            if any(p.search(line) for p in PACKAGE_ENUM_PATTERNS):
                window_start = max(0, i - 50)
                window_end = min(len(lines), i + 50)
                window = "".join(lines[window_start:window_end])
                urls = URL_PATTERN.findall(window)
                for u in urls:
                    u = u.rstrip(".,;)")
                    if not any(skip in u for skip in [
                        "schemas.android.com", "www.w3.org",
                        "xmlns", "apache.org", "github.com",
                    ]):
                        if u not in results["destination_urls"]:
                            results["destination_urls"].append(u)

    return results


# --- Layer 3: SDK Extraction ---

def detect_sdks(jadx_dir):
    """Check which analytics/attribution SDKs are present."""
    detected = {}
    if not jadx_dir or not os.path.isdir(jadx_dir):
        return detected, []

    for sdk_prefix, sdk_name in KNOWN_SDKS.items():
        sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
        if os.path.isdir(sdk_path):
            detected[sdk_prefix] = sdk_name

    sdks_querying = []
    for sdk_prefix, sdk_name in detected.items():
        sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
        for dirpath, _, filenames in os.walk(sdk_path):
            found = False
            for f in filenames:
                if not f.endswith(".java"):
                    continue
                try:
                    with open(os.path.join(dirpath, f), "r", errors="ignore") as fh:
                        content = fh.read()
                except OSError:
                    continue
                if any(p.search(content) for p in PACKAGE_ENUM_PATTERNS):
                    sdks_querying.append(sdk_name)
                    found = True
                    break
            if found:
                break

    return detected, sdks_querying


# --- Layer 4: Privacy Signal Profiling ---

def classify_permissions(permissions):
    """Group permissions into privacy risk categories."""
    risk_categories = {}
    for category, perms in PRIVACY_PERMISSION_MAP.items():
        matched = [p for p in permissions if p in perms]
        if matched:
            risk_categories[category] = matched
    return risk_categories


def classify_queried_packages(queried_packages):
    """Check if queried packages include work, lending, or competitor apps."""
    queried_lower = [p.lower() for p in queried_packages]
    work = [w for w in WORK_APP_PACKAGES if w.lower() in queried_lower]
    lending = [l for l in LENDING_APP_PACKAGES if l.lower() in queried_lower]
    ecom = [e for e in ECOMMERCE_APP_PACKAGES if e.lower() in queried_lower]
    return work, lending, ecom


def scan_privacy_code_patterns(java_files):
    """Scan decompiled code for privacy-sensitive API usage."""
    code_signals = {key: False for key in PRIVACY_CODE_PATTERNS}

    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                content = fh.read()
        except OSError:
            continue

        for signal_name, patterns in PRIVACY_CODE_PATTERNS.items():
            if code_signals[signal_name]:
                continue
            for pat in patterns:
                if pat.search(content):
                    code_signals[signal_name] = True
                    break

        if all(code_signals.values()):
            break

    return code_signals


def compute_privacy_score(result):
    """Compute a raw privacy risk score. 1 point per signal, simple and equal-weighted.

    Returns (raw_score, breakdown_dict) where breakdown_dict shows what scored.
    Final 0-100 normalization happens in write_score_breakdown_csv() using max across all apps.
    """
    breakdown = {}

    # Section A: Privacy signals (1 pt each, ACTIVE = permission OR code confirmed)
    # Maps: (signal_name, permission_csv_col, code_csv_col)
    privacy_signals = [
        ("sms_access", "sms_reading", "sms_code_confirmed"),
        ("call_log_access", "call_log_access", "call_log_code_confirmed"),
        ("contact_harvesting", "contact_harvesting", "contact_code_confirmed"),
        ("accessibility_abuse", "accessibility_abuse", "accessibility_code_confirmed"),
        ("location_tracking", "location_tracking", "location_code_confirmed"),
        ("device_fingerprinting", "device_fingerprinting", "device_id_code_confirmed"),
        ("wifi_ssid_collection", "wifi_collection", "wifi_code_confirmed"),
        ("bluetooth_scanning", "bluetooth_scanning", "bluetooth_code_confirmed"),
        ("camera_mic", None, None),  # permission-only check (no code signal column)
        ("screen_capture", "screen_capture", "screen_capture_code_confirmed"),
        ("clipboard_access", None, "clipboard_code_confirmed"),  # no permission column
        ("network_profiling", None, None),  # permission-only check
        ("calendar_access", "calendar_access", "calendar_code_confirmed"),
        ("storage_access", None, None),  # permission-only check
        ("ui_manipulation", None, None),  # permission-only check
    ]

    # For signals that don't have dedicated perm/code columns, check risk_categories
    risk_cats_str = str(result.get("risk_categories", ""))
    risk_cats = {c.strip() for c in risk_cats_str.split(";") if c.strip()}

    signal_score = 0
    for signal_name, perm_col, code_col in privacy_signals:
        has_perm = False
        has_code = False

        if perm_col:
            has_perm = str(result.get(perm_col, False)).lower() == "true"
        else:
            # Check risk_categories for this signal
            has_perm = signal_name in risk_cats

        if code_col:
            has_code = str(result.get(code_col, False)).lower() == "true"
        else:
            # Signals without code columns: score if permission is present
            # (camera_mic, network_profiling, storage_access, ui_manipulation)
            has_code = has_perm  # treat permission-only signals as active if declared

        active = has_perm or has_code
        breakdown[f"signal_{signal_name}"] = 1 if active else 0
        if active:
            signal_score += 1

    breakdown["signal_subtotal"] = signal_score

    # Section B: App surveillance (1 pt per queried package, 1 pt per declared intent)
    num_packages = int(result.get("num_queried_packages", 0) or 0)
    num_intents = int(result.get("num_declared_intents", 0) or 0)
    breakdown["queried_packages_count"] = num_packages
    breakdown["declared_intents_count"] = num_intents
    breakdown["surveillance_subtotal"] = num_packages + num_intents

    # Section C: Bonus (1 pt each)
    has_accessibility_svc = str(result.get("accessibility_abuse", False)).lower() == "true"
    has_exfiltration = str(result.get("exfiltration_pattern_detected", False)).lower() == "true"
    breakdown["bonus_accessibility_service"] = 1 if has_accessibility_svc else 0
    breakdown["bonus_exfiltration"] = 1 if has_exfiltration else 0
    breakdown["bonus_subtotal"] = breakdown["bonus_accessibility_service"] + breakdown["bonus_exfiltration"]

    raw = signal_score + num_packages + num_intents + breakdown["bonus_subtotal"]
    breakdown["raw_total"] = raw

    return raw, breakdown


# --- Layer 5: Business Logic & Dark Patterns ---

def detect_ab_testing(jadx_dir, java_files):
    """Detect A/B testing SDKs and feature flag patterns."""
    sdks_found = []
    code_patterns_found = False

    # Check for SDK directories
    if jadx_dir and os.path.isdir(jadx_dir):
        for sdk_prefix, sdk_name in AB_TEST_SDKS.items():
            sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
            if os.path.isdir(sdk_path):
                sdks_found.append(sdk_name)

    # Check for code patterns
    for jf in java_files:
        if code_patterns_found:
            break
        try:
            with open(jf, "r", errors="ignore") as fh:
                content = fh.read()
        except OSError:
            continue
        for pat in AB_TEST_CODE_PATTERNS:
            if pat.search(content):
                code_patterns_found = True
                break

    return sdks_found, code_patterns_found


def scan_business_logic_patterns(java_files):
    """Scan for context signals in API calls, dark patterns, retargeting, pricing."""
    results = {
        # 5b: Context signals
        "context_signals": {},
        # 5c: Dark patterns
        "dark_patterns": {},
        # 5d: Retargeting
        "retargeting": {},
        # 5e: Pricing
        "pricing_patterns": {},
    }

    # We scan a limited chunk per file for the complex regex patterns
    # to avoid excessive processing time
    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                # Read up to 500KB per file for these pattern scans
                content = fh.read(512000)
        except OSError:
            continue

        # Skip framework boilerplate files for nagging_permission detection
        jf_str = str(jf)
        _is_framework_file = any(frag in jf_str for frag in [
            "com/facebook/react/modules/permissions/",
            "io/flutter/embedding/",
            "com/google/firebase/",
            "androidx/media3/",
            "androidx/compose/foundation/",
            "androidx/core/app/ActivityCompat",
            "androidx/activity/result/",
        ])

        # 5b: Context signals near API/pricing code
        for signal_name, patterns in CONTEXT_SIGNAL_PATTERNS.items():
            if signal_name in results["context_signals"]:
                continue
            for pat in patterns:
                if pat.search(content):
                    results["context_signals"][signal_name] = True
                    break

        # 5c: Dark patterns
        for pattern_name, patterns in DARK_PATTERN_PATTERNS.items():
            if pattern_name == "nagging_permission" and _is_framework_file:
                continue
            if pattern_name in results["dark_patterns"]:
                continue
            for pat in patterns:
                if pat.search(content):
                    results["dark_patterns"][pattern_name] = True
                    break

        # 5d: Retargeting
        for pattern_name, patterns in RETARGETING_PATTERNS.items():
            if pattern_name in results["retargeting"]:
                continue
            for pat in patterns:
                if pat.search(content):
                    results["retargeting"][pattern_name] = True
                    break

        # 5e: Pricing
        for pattern_name, patterns in PRICING_PATTERNS.items():
            if pattern_name in results["pricing_patterns"]:
                continue
            for pat in patterns:
                if pat.search(content):
                    results["pricing_patterns"][pattern_name] = True
                    break

    return results


# --- Evidence-Collecting Variants (for findings files) ---

def search_code_patterns_with_evidence(jadx_dir, java_files):
    """Like search_code_patterns but also returns code evidence snippets."""
    results = {
        "uses_getInstalledPackages": False,
        "uses_getInstalledApplications": False,
        "uses_queryIntentActivities": False,
        "exfiltration_pattern_detected": False,
        "destination_urls": [],
    }
    evidence = {
        "getInstalledPackages": [],
        "getInstalledApplications": [],
        "queryIntentActivities": [],
        "exfiltration": [],
    }
    if not java_files:
        return results, evidence

    pattern_map = {
        "getInstalledPackages": PACKAGE_ENUM_PATTERNS[0],
        "getInstalledApplications": PACKAGE_ENUM_PATTERNS[1],
        "queryIntentActivities": PACKAGE_ENUM_PATTERNS[2],
    }

    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue

        content = "".join(lines)
        rel = _rel_path(jf, jadx_dir)

        for key, pat in pattern_map.items():
            if pat.search(content) is None:
                continue
            results_key = f"uses_{key}"
            results[results_key] = True
            if len(evidence[key]) < MAX_EVIDENCE_PER_PATTERN:
                for i, line in enumerate(lines):
                    if pat.search(line):
                        evidence[key].append({
                            "file": rel, "line_no": i + 1,
                            "snippet": _make_snippet(lines, i),
                        })
                        if len(evidence[key]) >= MAX_EVIDENCE_PER_PATTERN:
                            break

        has_enum_call = any(p.search(content) for p in PACKAGE_ENUM_PATTERNS)
        if not has_enum_call:
            continue

        has_serialization = EXFIL_INDICATORS[0].search(content) is not None
        has_http = EXFIL_INDICATORS[1].search(content) is not None
        if has_serialization and has_http:
            results["exfiltration_pattern_detected"] = True
            if len(evidence["exfiltration"]) < MAX_EVIDENCE_PER_PATTERN:
                evidence["exfiltration"].append({
                    "file": rel,
                    "note": "File has enum API + serialization + HTTP (possible exfiltration pipeline)",
                })

        for i, line in enumerate(lines):
            if any(p.search(line) for p in PACKAGE_ENUM_PATTERNS):
                window_start = max(0, i - 50)
                window_end = min(len(lines), i + 50)
                window = "".join(lines[window_start:window_end])
                urls = URL_PATTERN.findall(window)
                for u in urls:
                    u = u.rstrip(".,;)")
                    if not any(skip in u for skip in [
                        "schemas.android.com", "www.w3.org",
                        "xmlns", "apache.org", "github.com",
                    ]):
                        if u not in results["destination_urls"]:
                            results["destination_urls"].append(u)

    return results, evidence


def detect_sdks_with_evidence(jadx_dir):
    """Like detect_sdks but also returns evidence of SDK enumeration calls."""
    detected = {}
    evidence = {}  # sdk_name -> [{file, line_no, snippet}]
    if not jadx_dir or not os.path.isdir(jadx_dir):
        return detected, [], evidence

    for sdk_prefix, sdk_name in KNOWN_SDKS.items():
        sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
        if os.path.isdir(sdk_path):
            detected[sdk_prefix] = sdk_name

    sdks_querying = []
    for sdk_prefix, sdk_name in detected.items():
        sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
        for dirpath, _, filenames in os.walk(sdk_path):
            found = False
            for f in filenames:
                if not f.endswith(".java"):
                    continue
                fpath = os.path.join(dirpath, f)
                try:
                    with open(fpath, "r", errors="ignore") as fh:
                        lines = fh.readlines()
                except OSError:
                    continue
                content = "".join(lines)
                if any(p.search(content) for p in PACKAGE_ENUM_PATTERNS):
                    sdks_querying.append(sdk_name)
                    # Collect evidence
                    ev_list = []
                    for i, line in enumerate(lines):
                        if any(p.search(line) for p in PACKAGE_ENUM_PATTERNS):
                            ev_list.append({
                                "file": _rel_path(fpath, jadx_dir),
                                "line_no": i + 1,
                                "snippet": _make_snippet(lines, i, context=3),
                            })
                            if len(ev_list) >= 3:
                                break
                    evidence[sdk_name] = ev_list
                    found = True
                    break
            if found:
                break

    return detected, sdks_querying, evidence


def scan_privacy_code_with_evidence(java_files, jadx_dir):
    """Like scan_privacy_code_patterns but also returns evidence snippets."""
    code_signals = {key: False for key in PRIVACY_CODE_PATTERNS}
    evidence = {key: [] for key in PRIVACY_CODE_PATTERNS}

    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue

        content = "".join(lines)
        rel = _rel_path(jf, jadx_dir)

        for signal_name, patterns in PRIVACY_CODE_PATTERNS.items():
            if len(evidence[signal_name]) >= MAX_EVIDENCE_PER_PATTERN:
                continue
            for pat in patterns:
                if pat.search(content):
                    code_signals[signal_name] = True
                    for i, line in enumerate(lines):
                        if pat.search(line) and len(evidence[signal_name]) < MAX_EVIDENCE_PER_PATTERN:
                            evidence[signal_name].append({
                                "file": rel, "line_no": i + 1,
                                "snippet": _make_snippet(lines, i, context=3),
                            })
                    break

        if all(len(evidence[k]) >= MAX_EVIDENCE_PER_PATTERN for k in evidence):
            break

    return code_signals, evidence


def scan_business_logic_with_evidence(java_files, jadx_dir):
    """Like scan_business_logic_patterns but also returns evidence snippets."""
    results = {
        "context_signals": {},
        "dark_patterns": {},
        "retargeting": {},
        "pricing_patterns": {},
    }
    evidence = {
        "context_signals": {},
        "dark_patterns": {},
        "retargeting": {},
        "pricing_patterns": {},
    }

    all_pattern_groups = [
        ("context_signals", CONTEXT_SIGNAL_PATTERNS),
        ("dark_patterns", DARK_PATTERN_PATTERNS),
        ("retargeting", RETARGETING_PATTERNS),
        ("pricing_patterns", PRICING_PATTERNS),
    ]

    for jf in java_files:
        try:
            with open(jf, "r", errors="ignore") as fh:
                content = fh.read(512000)
        except OSError:
            continue

        rel = _rel_path(jf, jadx_dir)

        # Skip framework boilerplate files for nagging_permission detection
        _is_framework_file = any(frag in rel for frag in [
            "com/facebook/react/modules/permissions/",
            "io/flutter/embedding/",
            "com/google/firebase/",
            "androidx/media3/",
            "androidx/compose/foundation/",
            "androidx/core/app/ActivityCompat",
            "androidx/activity/result/",
        ])

        # Read lines separately for snippet building (only if needed)
        lines = None

        for group_key, pattern_dict in all_pattern_groups:
            for pattern_name, patterns in pattern_dict.items():
                # Skip nagging_permission detection in framework boilerplate files
                if pattern_name == "nagging_permission" and _is_framework_file:
                    continue
                if pattern_name in results[group_key]:
                    # Already found, but collect more evidence if under cap
                    if len(evidence[group_key].get(pattern_name, [])) >= MAX_EVIDENCE_PER_PATTERN:
                        continue
                for pat in patterns:
                    m = pat.search(content)
                    if m:
                        results[group_key][pattern_name] = True
                        # Build evidence
                        if lines is None:
                            try:
                                with open(jf, "r", errors="ignore") as fh:
                                    lines = fh.readlines()
                            except OSError:
                                lines = []
                        if pattern_name not in evidence[group_key]:
                            evidence[group_key][pattern_name] = []
                        if len(evidence[group_key][pattern_name]) < MAX_EVIDENCE_PER_PATTERN:
                            # Find the line containing the match start
                            pos = m.start()
                            char_count = 0
                            match_line = 0
                            for li, l in enumerate(lines):
                                char_count += len(l)
                                if char_count > pos:
                                    match_line = li
                                    break
                            evidence[group_key][pattern_name].append({
                                "file": rel, "line_no": match_line + 1,
                                "snippet": _make_snippet(lines, match_line, context=3),
                                "matched": m.group(0)[:200],
                            })
                        break

    return results, evidence


def detect_ab_testing_with_evidence(jadx_dir, java_files):
    """Like detect_ab_testing but with evidence."""
    sdks_found = []
    code_patterns_found = False
    evidence = []

    if jadx_dir and os.path.isdir(jadx_dir):
        for sdk_prefix, sdk_name in AB_TEST_SDKS.items():
            sdk_path = os.path.join(jadx_dir, "sources", *sdk_prefix.split("."))
            if os.path.isdir(sdk_path):
                sdks_found.append(sdk_name)

    for jf in java_files:
        if len(evidence) >= MAX_EVIDENCE_PER_PATTERN:
            break
        try:
            with open(jf, "r", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        content = "".join(lines)
        rel = _rel_path(jf, jadx_dir)
        for pat in AB_TEST_CODE_PATTERNS:
            if pat.search(content):
                code_patterns_found = True
                for i, line in enumerate(lines):
                    if pat.search(line) and len(evidence) < MAX_EVIDENCE_PER_PATTERN:
                        evidence.append({
                            "file": rel, "line_no": i + 1,
                            "snippet": _make_snippet(lines, i, context=3),
                        })
                break

    return sdks_found, code_patterns_found, evidence


# --- Findings File Writer ---

def write_findings_file(package_name, app_name, manifest_data, manifest_findings,
                        code_evidence, sdk_evidence, privacy_evidence,
                        ab_evidence, biz_evidence, result, output_dir):
    """Write a comprehensive findings file for one app."""
    findings_dir = os.path.join(output_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    fpath = os.path.join(findings_dir, f"{package_name}.txt")

    # Never overwrite a findings file that already has code evidence unless new data also has code
    if os.path.exists(fpath):
        has_new_code = any(x is not None for x in [code_evidence, sdk_evidence, privacy_evidence, ab_evidence, biz_evidence])
        if not has_new_code:
            with open(fpath, "r") as check_f:
                existing = check_f.read(5000)
            if "sources/" in existing and existing.count("|") > 10:
                print(f"  -> Skipped findings write: {package_name}.txt (has code evidence, not overwriting)")
                return

    with open(fpath, "w") as f:
        w = f.write  # shorthand

        w(f"{'='*80}\n")
        w(f"FINDINGS: {package_name} ({app_name})\n")
        w(f"{'='*80}\n")
        w(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
        w(f"Privacy Risk Score: {result.get('privacy_risk_score', 0)}/100\n\n")

        # === SECTION 1: MANIFEST ===
        w(f"{'─'*80}\n")
        w(f"SECTION 1: MANIFEST (Layer 1)\n")
        w(f"{'─'*80}\n\n")

        if manifest_data:
            w(f"Target SDK: {manifest_data.get('target_sdk', 'unknown')}\n")
            w(f"Query Method: {result.get('query_method', 'unknown')} — {result.get('method_detail', '')}\n")
            w(f"Accessibility Service: {'YES' if manifest_data.get('has_accessibility_service') else 'No'}\n\n")

        if manifest_findings:
            # Permissions by risk
            all_perms = []
            if manifest_findings["permissions_by_risk"]:
                for perms in manifest_findings["permissions_by_risk"].values():
                    all_perms.extend(perms)
                all_perms.extend(manifest_findings["other_permissions"])
            elif manifest_data and manifest_data.get("permissions"):
                all_perms = manifest_data["permissions"]

            if all_perms:
                runtime = [p for p in all_perms if p in RUNTIME_PERMISSIONS]
                install_time = [p for p in all_perms if p not in RUNTIME_PERMISSIONS]
                w(f"PERMISSIONS ({len(all_perms)} total — {len(runtime)} require user approval, {len(install_time)} granted automatically):\n\n")

                # Runtime permissions first (grouped by risk)
                if runtime:
                    w(f"  RUNTIME PERMISSIONS (require popup — user must tap Allow):\n")
                    for p in runtime:
                        # Find risk category
                        risk_label = "other"
                        if manifest_findings["permissions_by_risk"]:
                            for category, cat_perms in manifest_findings["permissions_by_risk"].items():
                                if p in cat_perms:
                                    risk_label = category
                                    break
                        w(f"    [{risk_label}] {p}\n")
                    w("\n")

                if install_time:
                    w(f"  INSTALL-TIME PERMISSIONS (granted automatically — no user prompt):\n")
                    for p in install_time:
                        risk_label = "other"
                        if manifest_findings["permissions_by_risk"]:
                            for category, cat_perms in manifest_findings["permissions_by_risk"].items():
                                if p in cat_perms:
                                    risk_label = category
                                    break
                        w(f"    [{risk_label}] {p}\n")
                    w("\n")

            # Queried packages
            pkgs = manifest_findings.get("queried_packages", [])
            if pkgs:
                w(f"QUERIED PACKAGES ({len(pkgs)}) — no permission required, extracted from <queries> XML block below:\n")
                for p in pkgs:
                    w(f"  {p}\n")
                w("\n")

            # Declared intents
            intents = manifest_findings.get("declared_intents", [])
            if intents:
                w(f"DECLARED INTENTS ({len(intents)}) — no permission required, app can silently discover installed apps:\n")
                for intent_str in intents:
                    w(f"  {intent_str}\n")
                w("\n")

            # Raw queries XML
            if manifest_findings.get("raw_queries_xml"):
                w(f"RAW <queries> XML:\n")
                w(f"{manifest_findings['raw_queries_xml']}\n\n")

        # === SECTION 2: ENUMERATION APIs ===
        w(f"{'─'*80}\n")
        w(f"SECTION 2: ENUMERATION APIs (Layer 2)\n")
        w(f"{'─'*80}\n\n")

        if code_evidence:
            for api_name in ["getInstalledPackages", "getInstalledApplications", "queryIntentActivities"]:
                matches = code_evidence.get(api_name, [])
                status = "FOUND" if matches else "not found"
                w(f"[{api_name}] — {status}\n")
                for ev in matches:
                    w(f"  {ev['file']}:{ev['line_no']}\n")
                    w(f"{ev['snippet']}\n\n")
                if not matches:
                    w("\n")

            # Exfiltration
            exfil = code_evidence.get("exfiltration", [])
            if exfil:
                w(f"[EXFILTRATION PATTERN] — DETECTED\n")
                for ev in exfil:
                    w(f"  {ev['file']}: {ev.get('note', '')}\n")
                w("\n")

            # Destination URLs
            urls = result.get("destination_urls", "")
            if urls:
                w(f"DESTINATION URLs (found near enumeration calls):\n")
                for u in (urls.split("; ") if isinstance(urls, str) else urls):
                    if u.strip():
                        w(f"  {u.strip()}\n")
                w("\n")
        else:
            w("  (jadx decompilation not available — no code analysis)\n\n")

        # === SECTION 3: SDKs ===
        w(f"{'─'*80}\n")
        w(f"SECTION 3: SDKs (Layer 3)\n")
        w(f"{'─'*80}\n\n")

        sdks_str = result.get("sdks_detected", "")
        if sdks_str:
            w(f"DETECTED SDKs:\n")
            for sdk in sdks_str.split("; "):
                if sdk.strip():
                    w(f"  {sdk.strip()}\n")
            w("\n")

            querying_str = result.get("sdks_querying_packages", "")
            if querying_str:
                w(f"SDKs WITH PACKAGE ENUMERATION:\n")
                for sdk in querying_str.split("; "):
                    if sdk.strip():
                        w(f"  {sdk.strip()}\n")
                        # Show evidence
                        if sdk_evidence and sdk.strip() in sdk_evidence:
                            for ev in sdk_evidence[sdk.strip()]:
                                w(f"    {ev['file']}:{ev['line_no']}\n")
                                w(f"{ev['snippet']}\n\n")
                w("\n")
        else:
            w("  (no SDKs detected or jadx not available)\n\n")

        # === SECTION 4: PRIVACY SIGNALS ===
        w(f"{'─'*80}\n")
        w(f"SECTION 4: PRIVACY SIGNALS (Layer 4)\n")
        w(f"{'─'*80}\n\n")

        signal_display = {
            "wifi_ssid_collection": ("WiFi SSID Collection", "wifi_collection", "wifi_code_confirmed"),
            "contact_reading": ("Contact Harvesting", "contact_harvesting", "contact_code_confirmed"),
            "sms_reading": ("SMS Reading", "sms_reading", "sms_code_confirmed"),
            "call_log_reading": ("Call Log Access", "call_log_access", "call_log_code_confirmed"),
            "device_id_collection": ("Device ID Collection", "device_fingerprinting", "device_id_code_confirmed"),
            "location_collection": ("Location Tracking", "location_tracking", "location_code_confirmed"),
            "bluetooth_scanning": ("Bluetooth Scanning", "bluetooth_scanning", "bluetooth_code_confirmed"),
            "calendar_reading": ("Calendar Access", "calendar_access", "calendar_code_confirmed"),
            "clipboard_access": ("Clipboard Access", "clipboard_access", "clipboard_code_confirmed"),
            "accessibility_abuse": ("Accessibility Abuse", "accessibility_abuse", "accessibility_code_confirmed"),
            "screen_capture": ("Screen Capture", "screen_capture", "screen_capture_code_confirmed"),
        }

        for signal_key, (display_name, perm_key, code_key) in signal_display.items():
            has_perm = result.get(perm_key, False)
            has_code = result.get(code_key, False)
            if has_perm and has_code:
                status = "ACTIVE — permission declared + code confirmed (app can access this)"
            elif has_code:
                status = "CODE ONLY — code exists but permission not declared (blocked by Android, likely from bundled SDK)"
            elif has_perm:
                status = "PERMISSION ONLY — permission declared but no matching code found in decompiled source"
            else:
                status = "not detected"

            w(f"[{display_name}] {status}\n")
            if privacy_evidence and signal_key in privacy_evidence:
                for ev in privacy_evidence[signal_key]:
                    w(f"  {ev['file']}:{ev['line_no']}\n")
                    w(f"{ev['snippet']}\n\n")
            elif has_perm or has_code:
                w("\n")

        # Queried app categories
        if result.get("queries_work_apps"):
            w(f"\nQUERIES WORK APPS: {result['queries_work_apps']}\n")
        if result.get("queries_lending_apps"):
            w(f"QUERIES LENDING APPS: {result['queries_lending_apps']}\n")
        if result.get("queries_ecommerce_apps"):
            w(f"QUERIES ECOMMERCE APPS: {result['queries_ecommerce_apps']}\n")
        w("\n")

        # === SECTION 5: BUSINESS LOGIC & DARK PATTERNS ===
        w(f"{'─'*80}\n")
        w(f"SECTION 5: BUSINESS LOGIC & DARK PATTERNS (Layer 5)\n")
        w(f"{'─'*80}\n\n")

        # 5a: A/B testing
        ab_sdks_str = result.get("ab_test_sdks", "")
        ab_code = result.get("ab_test_code", False)
        w(f"A/B TESTING:\n")
        if ab_sdks_str:
            w(f"  SDKs: {ab_sdks_str}\n")
        if ab_code:
            w(f"  Custom feature flag code: YES\n")
        if ab_evidence:
            for ev in ab_evidence:
                w(f"  {ev['file']}:{ev['line_no']}\n")
                w(f"{ev['snippet']}\n\n")
        if not ab_sdks_str and not ab_code:
            w(f"  not detected\n")
        w("\n")

        # 5b: Context signals
        w(f"CONTEXT SIGNALS IN APIs:\n")
        ctx_map = {
            "network_state_in_api": ("Network state near pricing/API", "ctx_network_in_api"),
            "battery_state_in_api": ("Battery level near pricing/API", "ctx_battery_in_api"),
            "device_info_in_headers": ("Device info in HTTP headers", "ctx_device_in_headers"),
            "time_based_logic": ("Time-of-day near pricing", "ctx_time_based_logic"),
        }
        any_ctx = False
        for ctx_key, (display, result_key) in ctx_map.items():
            if result.get(result_key, False):
                any_ctx = True
                w(f"  [{display}] DETECTED\n")
                if biz_evidence and ctx_key in biz_evidence.get("context_signals", {}):
                    for ev in biz_evidence["context_signals"][ctx_key]:
                        w(f"    {ev['file']}:{ev['line_no']}\n")
                        w(f"{ev['snippet']}\n\n")
        if not any_ctx:
            w(f"  not detected\n")
        w("\n")

        # 5c: Dark patterns
        w(f"DARK PATTERNS ({result.get('dark_pattern_count', 0)} types detected):\n")
        dark_map = {
            "fake_urgency_timer": ("Fake Urgency Timer", "dark_fake_urgency"),
            "fake_scarcity": ("Fake Scarcity", "dark_fake_scarcity"),
            "confirm_shaming": ("Confirm Shaming", "dark_confirm_shaming"),
            "exit_interception": ("Exit Interception", "dark_exit_interception"),
            "forced_continuity": ("Forced Continuity", "dark_forced_continuity"),
            "nagging_permission": ("Nagging Permission Requests", "dark_nagging_permission"),
        }
        any_dark = False
        for dark_key, (display, result_key) in dark_map.items():
            if result.get(result_key, False):
                any_dark = True
                w(f"  [{display}] DETECTED\n")
                if biz_evidence and dark_key in biz_evidence.get("dark_patterns", {}):
                    for ev in biz_evidence["dark_patterns"][dark_key]:
                        w(f"    {ev['file']}:{ev['line_no']}\n")
                        matched = ev.get('matched', '')
                        if matched:
                            w(f"    matched: {matched[:150]}\n")
                        w(f"{ev['snippet']}\n\n")
        if not any_dark:
            w(f"  not detected\n")
        w("\n")

        # 5d: Retargeting
        w(f"RETARGETING PATTERNS:\n")
        retarget_map = {
            "cart_abandonment": ("Cart Abandonment", "retarget_cart_abandonment"),
            "uninstall_tracking": ("Uninstall Tracking", "retarget_uninstall_tracking"),
            "re_engagement": ("Re-engagement / Dormant User", "retarget_re_engagement"),
            "location_triggered": ("Location-triggered Notifications", "retarget_location_triggered"),
        }
        any_retarget = False
        for rt_key, (display, result_key) in retarget_map.items():
            if result.get(result_key, False):
                any_retarget = True
                w(f"  [{display}] DETECTED\n")
                if biz_evidence and rt_key in biz_evidence.get("retargeting", {}):
                    for ev in biz_evidence["retargeting"][rt_key]:
                        w(f"    {ev['file']}:{ev['line_no']}\n")
                        matched = ev.get('matched', '')
                        if matched:
                            w(f"    matched: {matched[:150]}\n")
                        w(f"{ev['snippet']}\n\n")
        if not any_retarget:
            w(f"  not detected\n")
        w("\n")

        # 5e: Pricing
        w(f"PRICING PATTERNS:\n")
        pricing_map = {
            "surge_dynamic_pricing": ("Surge / Dynamic Pricing", "pricing_surge_dynamic"),
            "personalized_pricing": ("Personalized Pricing", "pricing_personalized"),
            "price_anchoring": ("Price Anchoring", "pricing_anchoring"),
        }
        any_pricing = False
        for pr_key, (display, result_key) in pricing_map.items():
            if result.get(result_key, False):
                any_pricing = True
                w(f"  [{display}] DETECTED\n")
                if biz_evidence and pr_key in biz_evidence.get("pricing_patterns", {}):
                    for ev in biz_evidence["pricing_patterns"][pr_key]:
                        w(f"    {ev['file']}:{ev['line_no']}\n")
                        matched = ev.get('matched', '')
                        if matched:
                            w(f"    matched: {matched[:150]}\n")
                        w(f"{ev['snippet']}\n\n")
        if not any_pricing:
            w(f"  not detected\n")
        w("\n")

        w(f"{'='*80}\n")
        w(f"END OF FINDINGS: {package_name}\n")
        w(f"{'='*80}\n")

    print(f"  -> Findings saved: findings/{package_name}.txt")
    return fpath


def append_code_evidence(package_name, code_evidence, sdk_evidence,
                         privacy_evidence, ab_evidence, biz_evidence,
                         result, output_dir):
    """Append code snippets to an existing findings file. Never overwrites existing content."""
    findings_dir = os.path.join(output_dir, "findings")
    fpath = os.path.join(findings_dir, f"{package_name}.txt")

    if not os.path.exists(fpath):
        print(f"  -> No existing findings file for {package_name}, skipping")
        return

    has_any = any(x is not None for x in [code_evidence, sdk_evidence, privacy_evidence, ab_evidence, biz_evidence])
    if not has_any:
        print(f"  -> No code evidence extracted for {package_name}")
        return

    # Check if file already has code evidence — skip if so
    with open(fpath, "r") as f:
        existing = f.read()
    if "CODE EVIDENCE APPENDIX" in existing:
        print(f"  -> {package_name}.txt already has code evidence, skipping")
        return

    with open(fpath, "a") as f:
        w = f.write

        # Remove the END line if present so appendix comes before it
        # Actually just append after everything
        w(f"\n{'='*80}\n")
        w(f"CODE EVIDENCE APPENDIX (extracted from decompiled source)\n")
        w(f"{'='*80}\n\n")

        # Section 2: Enumeration APIs
        if code_evidence:
            w(f"{'─'*80}\n")
            w(f"ENUMERATION API CODE (Layer 2)\n")
            w(f"{'─'*80}\n\n")
            for api_name in ["getInstalledPackages", "getInstalledApplications", "queryIntentActivities"]:
                matches = code_evidence.get(api_name, [])
                if matches:
                    w(f"[{api_name}] — {len(matches)} match(es)\n")
                    for ev in matches:
                        w(f"  {ev['file']}:{ev['line_no']}\n")
                        w(f"{ev['snippet']}\n\n")

            exfil = code_evidence.get("exfiltration", [])
            if exfil:
                w(f"[EXFILTRATION PATTERN]\n")
                for ev in exfil:
                    w(f"  {ev['file']}: {ev.get('note', '')}\n")
                w("\n")

        # Section 3: SDK code
        if sdk_evidence:
            w(f"{'─'*80}\n")
            w(f"SDK CODE (Layer 3)\n")
            w(f"{'─'*80}\n\n")
            for sdk_name, evs in sdk_evidence.items():
                w(f"[{sdk_name}]\n")
                for ev in evs:
                    w(f"  {ev['file']}:{ev['line_no']}\n")
                    w(f"{ev['snippet']}\n\n")

        # Section 4: Privacy signal code
        if privacy_evidence:
            w(f"{'─'*80}\n")
            w(f"PRIVACY SIGNAL CODE (Layer 4)\n")
            w(f"{'─'*80}\n\n")
            signal_names = {
                "wifi_ssid_collection": "WiFi SSID Collection",
                "contact_reading": "Contact Harvesting",
                "sms_reading": "SMS Reading",
                "call_log_reading": "Call Log Access",
                "device_id_collection": "Device ID Collection",
                "location_collection": "Location Tracking",
                "bluetooth_scanning": "Bluetooth Scanning",
                "calendar_reading": "Calendar Access",
                "clipboard_access": "Clipboard Access",
                "accessibility_abuse": "Accessibility Abuse",
                "screen_capture": "Screen Capture",
            }
            for signal_key, evs in privacy_evidence.items():
                display = signal_names.get(signal_key, signal_key)
                w(f"[{display}]\n")
                for ev in evs:
                    w(f"  {ev['file']}:{ev['line_no']}\n")
                    w(f"{ev['snippet']}\n\n")

        # Section 5: Business logic code
        has_biz = False
        if ab_evidence:
            if not has_biz:
                w(f"{'─'*80}\n")
                w(f"BUSINESS LOGIC & DARK PATTERN CODE (Layer 5)\n")
                w(f"{'─'*80}\n\n")
                has_biz = True
            w(f"[A/B Testing]\n")
            for ev in ab_evidence:
                w(f"  {ev['file']}:{ev['line_no']}\n")
                w(f"{ev['snippet']}\n\n")

        if biz_evidence:
            if not has_biz:
                w(f"{'─'*80}\n")
                w(f"BUSINESS LOGIC & DARK PATTERN CODE (Layer 5)\n")
                w(f"{'─'*80}\n\n")
                has_biz = True

            for section_name, section_key in [
                ("CONTEXT SIGNALS", "context_signals"),
                ("DARK PATTERNS", "dark_patterns"),
                ("RETARGETING", "retargeting"),
                ("PRICING PATTERNS", "pricing_patterns"),
            ]:
                section_data = biz_evidence.get(section_key, {})
                if section_data:
                    w(f"{section_name}:\n\n")
                    for pattern_key, evs in section_data.items():
                        w(f"  [{pattern_key}]\n")
                        for ev in evs:
                            w(f"    {ev['file']}:{ev['line_no']}\n")
                            matched = ev.get('matched', '')
                            if matched:
                                w(f"    matched: {matched[:150]}\n")
                            w(f"{ev['snippet']}\n\n")

        w(f"\n{'='*80}\n")
        w(f"END OF CODE EVIDENCE: {package_name}\n")
        w(f"{'='*80}\n")

    print(f"  -> Code evidence appended to: findings/{package_name}.txt")


# --- Main Analysis ---

def analyze_apk(apk_path, output_dir=None):
    """Full analysis pipeline for a single APK."""
    print(f"\n{'='*60}")
    print(f"Analyzing: {apk_path.name}")
    print(f"{'='*60}")

    stem = apk_path.stem
    if "_" in stem:
        stem = stem.split("_")[0]

    result = {
        "app_name": stem, "package_name": "",
        "query_method": "Error", "method_detail": "",
        "num_queried_packages": 0, "queried_package_list": "",
        "num_declared_intents": 0, "declared_intent_list": "",
        "uses_getInstalledPackages": False, "uses_getInstalledApplications": False,
        "uses_queryIntentActivities": False, "exfiltration_pattern_detected": False,
        "destination_urls": "",
        "sdks_detected": "", "sdks_querying_packages": "",
        "risk_categories": "", "privacy_risk_score": 0,
        "wifi_collection": False, "wifi_code_confirmed": False,
        "contact_harvesting": False, "contact_code_confirmed": False,
        "sms_reading": False, "sms_code_confirmed": False,
        "call_log_access": False, "call_log_code_confirmed": False,
        "device_fingerprinting": False, "device_id_code_confirmed": False,
        "location_tracking": False, "location_code_confirmed": False,
        "bluetooth_scanning": False, "bluetooth_code_confirmed": False,
        "calendar_access": False, "calendar_code_confirmed": False,
        "clipboard_access": False, "clipboard_code_confirmed": False,
        "accessibility_abuse": False, "accessibility_code_confirmed": False,
        "screen_capture": False, "screen_capture_code_confirmed": False,
        "queries_work_apps": "", "queries_lending_apps": "", "queries_ecommerce_apps": "",
        "ab_test_sdks": "", "ab_test_code": False,
        "ctx_network_in_api": False, "ctx_battery_in_api": False,
        "ctx_device_in_headers": False, "ctx_time_based_logic": False,
        "dark_fake_urgency": False, "dark_fake_scarcity": False,
        "dark_confirm_shaming": False, "dark_exit_interception": False,
        "dark_forced_continuity": False, "dark_nagging_permission": False,
        "retarget_cart_abandonment": False, "retarget_uninstall_tracking": False,
        "retarget_re_engagement": False, "retarget_location_triggered": False,
        "pricing_surge_dynamic": False, "pricing_personalized": False,
        "pricing_anchoring": False,
        "dark_pattern_count": 0, "business_logic_summary": "",
        "target_sdk": "", "all_permissions": "",
        "apk_file_date": datetime.datetime.fromtimestamp(
            apk_path.stat().st_mtime
        ).strftime("%Y-%m-%d"),
    }

    manifest_data = None
    manifest_findings = None
    code_evidence = None
    sdk_evidence = None
    privacy_evidence = None
    ab_evidence = None
    biz_evidence = None

    with tempfile.TemporaryDirectory() as work_dir:
        # Layer 1: Manifest
        print("  [1/5] Decoding manifest...")
        decoded_dir = decode_manifest(apk_path, work_dir)
        if decoded_dir:
            manifest_data = analyze_manifest(decoded_dir)
            if manifest_data:
                result["package_name"] = manifest_data["package_name"]
                result["app_name"] = manifest_data["app_label"] or apk_path.stem
                result["target_sdk"] = manifest_data["target_sdk"]
                result["query_method"] = manifest_data["query_method"]
                result["method_detail"] = manifest_data["method_detail"]
                result["num_queried_packages"] = len(manifest_data["queried_packages"])
                result["num_declared_intents"] = manifest_data.get("num_declared_intents", 0)
                result["queried_package_list"] = "; ".join(manifest_data["queried_packages"])
                result["all_permissions"] = "; ".join(manifest_data["permissions"])
                print(f"  -> Package: {manifest_data['package_name']}")
                print(f"  -> Query method: {manifest_data['query_method']}")

                risk_cats = classify_permissions(manifest_data["permissions"])
                result["risk_categories"] = "; ".join(sorted(risk_cats.keys()))
                result["contact_harvesting"] = "contact_harvesting" in risk_cats
                result["sms_reading"] = "sms_access" in risk_cats
                result["call_log_access"] = "call_log_access" in risk_cats
                result["device_fingerprinting"] = "device_fingerprinting" in risk_cats
                result["location_tracking"] = "location_tracking" in risk_cats
                # WiFi SSID collection requires ACCESS_WIFI_STATE or CHANGE_WIFI_STATE specifically.
                # ACCESS_NETWORK_STATE (which triggers network_profiling) only gives connection type/carrier info,
                # NOT WiFi SSID/BSSID — so we check permissions directly instead of using the risk_cats bucket.
                wifi_perms = {"android.permission.ACCESS_WIFI_STATE", "android.permission.CHANGE_WIFI_STATE"}
                result["wifi_collection"] = bool(wifi_perms & set(manifest_data["permissions"]))
                result["bluetooth_scanning"] = "bluetooth_scanning" in risk_cats
                result["calendar_access"] = "calendar_access" in risk_cats
                result["accessibility_abuse"] = manifest_data["has_accessibility_service"]

                if risk_cats:
                    print(f"  -> Risk categories: {', '.join(sorted(risk_cats.keys()))}")

                work_apps, lending_apps, ecom_apps = classify_queried_packages(manifest_data["queried_packages"])
                result["queries_work_apps"] = "; ".join(work_apps)
                result["queries_lending_apps"] = "; ".join(lending_apps)
                result["queries_ecommerce_apps"] = "; ".join(ecom_apps)
                if work_apps:
                    print(f"  -> [!] Checks for work apps: {', '.join(work_apps)}")
                if lending_apps:
                    print(f"  -> [!] Checks for lending apps: {', '.join(lending_apps)}")

                # Collect manifest findings for findings file
                manifest_findings = collect_manifest_findings(decoded_dir, manifest_data)
                # Store full intent list in CSV
                result["declared_intent_list"] = "; ".join(manifest_findings.get("declared_intents", []))
            else:
                print("  [WARN] Could not parse manifest")
        else:
            print("  [WARN] apktool decode failed")

        # Layer 2: Code analysis
        print("  [2/5] Decompiling code (this may take a while)...")
        jadx_dir = decompile_code(apk_path, work_dir)
        java_files = collect_java_files(jadx_dir)

        if java_files:
            code_results, code_evidence = search_code_patterns_with_evidence(jadx_dir, java_files)
            result["uses_getInstalledPackages"] = code_results["uses_getInstalledPackages"]
            result["uses_getInstalledApplications"] = code_results["uses_getInstalledApplications"]
            result["uses_queryIntentActivities"] = code_results["uses_queryIntentActivities"]
            result["exfiltration_pattern_detected"] = code_results["exfiltration_pattern_detected"]
            result["destination_urls"] = "; ".join(code_results["destination_urls"][:20])

            apis_found = []
            if code_results["uses_getInstalledPackages"]: apis_found.append("getInstalledPackages")
            if code_results["uses_getInstalledApplications"]: apis_found.append("getInstalledApplications")
            if code_results["uses_queryIntentActivities"]: apis_found.append("queryIntentActivities")
            print(f"  -> API calls found: {', '.join(apis_found) or 'None'}")
            if code_results["exfiltration_pattern_detected"]:
                print("  -> [!] Exfiltration pattern detected")

            # Layer 3: SDK detection
            print("  [3/5] Detecting SDKs...")
            detected_sdks, sdks_querying, sdk_evidence = detect_sdks_with_evidence(jadx_dir)
            result["sdks_detected"] = "; ".join(sorted(detected_sdks.values()))
            result["sdks_querying_packages"] = "; ".join(sorted(sdks_querying))
            print(f"  -> SDKs found: {len(detected_sdks)}")
            if sdks_querying:
                print(f"  -> SDKs querying packages: {', '.join(sdks_querying)}")

            # Layer 4: Privacy code patterns
            print("  [4/5] Scanning privacy signals...")
            code_signals, privacy_evidence = scan_privacy_code_with_evidence(java_files, jadx_dir)
            result["wifi_code_confirmed"] = code_signals.get("wifi_ssid_collection", False)
            result["contact_code_confirmed"] = code_signals.get("contact_reading", False)
            result["sms_code_confirmed"] = code_signals.get("sms_reading", False)
            result["call_log_code_confirmed"] = code_signals.get("call_log_reading", False)
            result["device_id_code_confirmed"] = code_signals.get("device_id_collection", False)
            result["location_code_confirmed"] = code_signals.get("location_collection", False)
            result["bluetooth_code_confirmed"] = code_signals.get("bluetooth_scanning", False)
            result["calendar_code_confirmed"] = code_signals.get("calendar_reading", False)
            result["clipboard_code_confirmed"] = code_signals.get("clipboard_access", False)
            result["accessibility_code_confirmed"] = code_signals.get("accessibility_abuse", False)
            result["screen_capture_code_confirmed"] = code_signals.get("screen_capture", False)

            confirmed = []
            signal_map = {
                "WiFi SSID": (result["wifi_collection"], result["wifi_code_confirmed"]),
                "Contacts": (result["contact_harvesting"], result["contact_code_confirmed"]),
                "SMS": (result["sms_reading"], result["sms_code_confirmed"]),
                "Call logs": (result["call_log_access"], result["call_log_code_confirmed"]),
                "Device IDs": (result["device_fingerprinting"], result["device_id_code_confirmed"]),
                "Location": (result["location_tracking"], result["location_code_confirmed"]),
                "Bluetooth": (result["bluetooth_scanning"], result["bluetooth_code_confirmed"]),
                "Calendar": (result["calendar_access"], result["calendar_code_confirmed"]),
                "Clipboard": (False, result["clipboard_code_confirmed"]),
                "Accessibility": (result["accessibility_abuse"], result["accessibility_code_confirmed"]),
            }
            for name, (perm, code) in signal_map.items():
                if perm and code: confirmed.append(f"{name} [P+C]")
                elif code: confirmed.append(f"{name} [C]")
                elif perm: confirmed.append(f"{name} [P]")
            if confirmed:
                print(f"  -> Privacy signals: {', '.join(confirmed)}")

            risk_cats = classify_permissions(manifest_data["permissions"]) if manifest_data else {}
            raw_score, _ = compute_privacy_score(result)
            result["privacy_risk_score"] = raw_score  # raw; normalized to 0-100 in breakdown CSV
            print(f"  -> Privacy risk score (raw): {raw_score}")

            # Layer 5: Business logic & dark patterns
            print("  [5/5] Scanning business logic & dark patterns...")

            ab_sdks, ab_code, ab_evidence = detect_ab_testing_with_evidence(jadx_dir, java_files)
            result["ab_test_sdks"] = "; ".join(ab_sdks)
            result["ab_test_code"] = ab_code
            if ab_sdks or ab_code:
                parts = []
                if ab_sdks: parts.append(f"SDKs: {', '.join(ab_sdks)}")
                if ab_code: parts.append("custom feature flags")
                print(f"  -> A/B testing: {'; '.join(parts)}")

            biz, biz_evidence = scan_business_logic_with_evidence(java_files, jadx_dir)

            result["ctx_network_in_api"] = "network_state_in_api" in biz["context_signals"]
            result["ctx_battery_in_api"] = "battery_state_in_api" in biz["context_signals"]
            result["ctx_device_in_headers"] = "device_info_in_headers" in biz["context_signals"]
            result["ctx_time_based_logic"] = "time_based_logic" in biz["context_signals"]
            if biz["context_signals"]:
                print(f"  -> Context signals in APIs: {', '.join(biz['context_signals'].keys())}")

            result["dark_fake_urgency"] = "fake_urgency_timer" in biz["dark_patterns"]
            result["dark_fake_scarcity"] = "fake_scarcity" in biz["dark_patterns"]
            result["dark_confirm_shaming"] = "confirm_shaming" in biz["dark_patterns"]
            result["dark_exit_interception"] = "exit_interception" in biz["dark_patterns"]
            result["dark_forced_continuity"] = "forced_continuity" in biz["dark_patterns"]
            result["dark_nagging_permission"] = "nagging_permission" in biz["dark_patterns"]
            result["dark_pattern_count"] = len(biz["dark_patterns"])
            if biz["dark_patterns"]:
                print(f"  -> [!] Dark patterns: {', '.join(biz['dark_patterns'].keys())}")

            result["retarget_cart_abandonment"] = "cart_abandonment" in biz["retargeting"]
            result["retarget_uninstall_tracking"] = "uninstall_tracking" in biz["retargeting"]
            result["retarget_re_engagement"] = "re_engagement" in biz["retargeting"]
            result["retarget_location_triggered"] = "location_triggered" in biz["retargeting"]
            if biz["retargeting"]:
                print(f"  -> Retargeting: {', '.join(biz['retargeting'].keys())}")

            result["pricing_surge_dynamic"] = "surge_dynamic_pricing" in biz["pricing_patterns"]
            result["pricing_personalized"] = "personalized_pricing" in biz["pricing_patterns"]
            result["pricing_anchoring"] = "price_anchoring" in biz["pricing_patterns"]
            if biz["pricing_patterns"]:
                print(f"  -> [!] Pricing patterns: {', '.join(biz['pricing_patterns'].keys())}")

            summary_parts = []
            if ab_sdks or ab_code: summary_parts.append("A/B testing")
            if biz["context_signals"]: summary_parts.append(f"ctx:{','.join(biz['context_signals'].keys())}")
            if biz["dark_patterns"]: summary_parts.append(f"dark:{','.join(biz['dark_patterns'].keys())}")
            if biz["retargeting"]: summary_parts.append(f"retarget:{','.join(biz['retargeting'].keys())}")
            if biz["pricing_patterns"]: summary_parts.append(f"pricing:{','.join(biz['pricing_patterns'].keys())}")
            result["business_logic_summary"] = "; ".join(summary_parts)

        else:
            print("  [WARN] jadx decompilation failed, skipping code analysis")
            print("  [3/5] Skipped")
            print("  [4/5] Skipped")
            print("  [5/5] Skipped")
            if manifest_data:
                raw_score, _ = compute_privacy_score(result)
                result["privacy_risk_score"] = raw_score

    # Write findings file
    if output_dir:
        pkg = result.get("package_name") or stem
        write_findings_file(
            pkg, result.get("app_name", stem),
            manifest_data, manifest_findings,
            code_evidence, sdk_evidence, privacy_evidence,
            ab_evidence, biz_evidence, result, output_dir,
        )

    return result


def print_summary(results):
    """Print terminal summary report."""
    print(f"\n{'='*90}")
    print("SUMMARY REPORT")
    print(f"{'='*90}")

    if not results:
        print("No APKs analyzed.")
        return

    # --- Table 1: Package query methods ---
    print(f"\n--- APP DISCOVERY METHODS ---")
    header = f"{'App':<25} {'Method':<12} {'#Pkgs':<7} {'SDKs Collecting':<22} {'Exfil?'}"
    print(f"\n{header}")
    print("-" * len(header))
    for r in results:
        name = r["app_name"][:24]
        method = r["query_method"][:11]
        pkgs = str(r["num_queried_packages"])
        sdks = (r["sdks_querying_packages"] or "-")[:21]
        exfil = "YES" if r["exfiltration_pattern_detected"] else "-"
        print(f"{name:<25} {method:<12} {pkgs:<7} {sdks:<22} {exfil}")

    total = len(results)
    m1 = sum(1 for r in results if "1" in r["query_method"])
    m2 = sum(1 for r in results if "2" in r["query_method"])
    m3 = sum(1 for r in results if "3" in r["query_method"])
    m_none = sum(1 for r in results if r["query_method"].startswith("None"))
    print(f"\nMethod breakdown ({total} apps): M1={m1}  M2={m2}  M3={m3}  None={m_none}")

    # --- Table 2: Privacy signal heatmap ---
    print(f"\n--- PRIVACY SIGNAL HEATMAP ---")
    print(f"(P = permission, C = code confirms, . = not found)\n")
    signals = ["WiFi", "Cntcts", "SMS", "Call", "DevID", "Loc", "BT", "Cal", "Clip", "A11y"]
    header2 = f"{'App':<25} " + " ".join(f"{s:<6}" for s in signals) + f" {'Score':<6}"
    print(header2)
    print("-" * len(header2))

    perm_keys = [
        "wifi_collection", "contact_harvesting", "sms_reading", "call_log_access",
        "device_fingerprinting", "location_tracking", "bluetooth_scanning",
        "calendar_access", None, "accessibility_abuse",
    ]
    code_keys = [
        "wifi_code_confirmed", "contact_code_confirmed", "sms_code_confirmed",
        "call_log_code_confirmed", "device_id_code_confirmed", "location_code_confirmed",
        "bluetooth_code_confirmed", "calendar_code_confirmed",
        "clipboard_code_confirmed", "accessibility_code_confirmed",
    ]

    for r in results:
        name = r["app_name"][:24]
        cells = []
        for pk, ck in zip(perm_keys, code_keys):
            has_perm = r.get(pk, False) if pk else False
            has_code = r.get(ck, False)
            if has_perm and has_code: cells.append("P+C")
            elif has_code: cells.append("C")
            elif has_perm: cells.append("P")
            else: cells.append(".")
        score = r["privacy_risk_score"]
        print(f"{name:<25} " + " ".join(f"{c:<6}" for c in cells) + f" {score:<6}")

    # --- Table 3: Business Logic & Dark Patterns ---
    print(f"\n--- BUSINESS LOGIC & DARK PATTERNS ---\n")
    header3 = f"{'App':<25} {'A/B':<5} {'Urgency':<8} {'Scarcity':<9} {'ExitTrap':<9} {'CartRetgt':<10} {'Surge':<6} {'Personlz':<9} {'#Dark'}"
    print(header3)
    print("-" * len(header3))
    for r in results:
        name = r["app_name"][:24]
        ab = "Y" if (r["ab_test_sdks"] or r["ab_test_code"]) else "."
        urgency = "Y" if r["dark_fake_urgency"] else "."
        scarcity = "Y" if r["dark_fake_scarcity"] else "."
        exit_trap = "Y" if r["dark_exit_interception"] else "."
        cart = "Y" if r["retarget_cart_abandonment"] else "."
        surge = "Y" if r["pricing_surge_dynamic"] else "."
        personalized = "Y" if r["pricing_personalized"] else "."
        dark_count = str(r["dark_pattern_count"])
        print(f"{name:<25} {ab:<5} {urgency:<8} {scarcity:<9} {exit_trap:<9} {cart:<10} {surge:<6} {personalized:<9} {dark_count}")

    # Context signals summary
    ctx_apps = [r for r in results if any([
        r["ctx_network_in_api"], r["ctx_battery_in_api"],
        r["ctx_device_in_headers"], r["ctx_time_based_logic"],
    ])]
    if ctx_apps:
        print(f"\n--- CONTEXT SIGNALS SENT TO APIS ---")
        for r in ctx_apps:
            signals_list = []
            if r["ctx_network_in_api"]: signals_list.append("network_state")
            if r["ctx_battery_in_api"]: signals_list.append("battery_level")
            if r["ctx_device_in_headers"]: signals_list.append("device_info")
            if r["ctx_time_based_logic"]: signals_list.append("time_of_day")
            print(f"  {r['app_name']}: {', '.join(signals_list)}")

    # Retargeting details
    retarget_apps = [r for r in results if any([
        r["retarget_cart_abandonment"], r["retarget_uninstall_tracking"],
        r["retarget_re_engagement"], r["retarget_location_triggered"],
    ])]
    if retarget_apps:
        print(f"\n--- RETARGETING PATTERNS ---")
        for r in retarget_apps:
            patterns = []
            if r["retarget_cart_abandonment"]: patterns.append("cart_abandonment")
            if r["retarget_uninstall_tracking"]: patterns.append("uninstall_tracking")
            if r["retarget_re_engagement"]: patterns.append("re_engagement")
            if r["retarget_location_triggered"]: patterns.append("location_triggered")
            print(f"  {r['app_name']}: {', '.join(patterns)}")

    # --- Profile inference ---
    profilers = [r for r in results if r["queries_work_apps"] or r["queries_lending_apps"]]
    if profilers:
        print(f"\n--- PROFILE INFERENCE ---")
        for r in profilers:
            print(f"  {r['app_name']} ({r['package_name']})")
            if r["queries_work_apps"]: print(f"    Work apps: {r['queries_work_apps']}")
            if r["queries_lending_apps"]: print(f"    Lending apps: {r['queries_lending_apps']}")
            if r["queries_ecommerce_apps"]: print(f"    Ecommerce apps: {r['queries_ecommerce_apps']}")

    # --- Red flags ---
    red_flags = [r for r in results if r["exfiltration_pattern_detected"]]
    high_risk = [r for r in results if r["privacy_risk_score"] >= 60]
    dark_offenders = [r for r in results if r["dark_pattern_count"] >= 3]

    if red_flags or high_risk or dark_offenders:
        print(f"\n--- RED FLAGS ---")
    if red_flags:
        print(f"\n[!] Exfiltration patterns:")
        for r in red_flags:
            print(f"  - {r['app_name']}: {r['destination_urls'][:80]}")
    if high_risk:
        print(f"\n[!] High privacy risk (>=60):")
        for r in sorted(high_risk, key=lambda x: x["privacy_risk_score"], reverse=True):
            print(f"  - {r['app_name']}: {r['privacy_risk_score']}/100")
    if dark_offenders:
        print(f"\n[!] Heavy dark pattern usage (>=3 types):")
        for r in sorted(dark_offenders, key=lambda x: x["dark_pattern_count"], reverse=True):
            print(f"  - {r['app_name']}: {r['dark_pattern_count']} dark patterns")

    # --- Score distribution ---
    print(f"\n--- RISK SCORE DISTRIBUTION ---")
    low = sum(1 for r in results if r["privacy_risk_score"] < 30)
    med = sum(1 for r in results if 30 <= r["privacy_risk_score"] < 60)
    high_count = sum(1 for r in results if r["privacy_risk_score"] >= 60)
    print(f"  Low (<30): {low}  |  Medium (30-59): {med}  |  High (>=60): {high_count}")


def write_score_breakdown_csv(results, output_dir):
    """Write a CSV showing how each app's privacy risk score was calculated.

    Methodology: raw sub-scores, no normalization.
    - Section A: Privacy signals — 1 pt each, if permission OR code confirmed (max 15)
    - Section B: App surveillance — count of queried packages + count of declared intents
    - Section C: Bonus — accessibility service (1), exfiltration pattern (1)
    """
    all_breakdowns = []
    for r in results:
        raw, breakdown = compute_privacy_score(r)
        breakdown["app_name"] = r.get("app_name", "")
        breakdown["package_name"] = r.get("package_name", "")
        all_breakdowns.append(breakdown)

    # Store raw total as the score (no normalization)
    for r, b in zip(results, all_breakdowns):
        r["privacy_risk_score"] = b["raw_total"]

    # Build CSV
    signal_names = [
        "sms_access", "call_log_access", "contact_harvesting",
        "accessibility_abuse", "location_tracking", "device_fingerprinting",
        "wifi_ssid_collection", "bluetooth_scanning", "camera_mic",
        "screen_capture", "clipboard_access", "network_profiling",
        "calendar_access", "storage_access", "ui_manipulation",
    ]

    columns = ["app_name", "package_name"]
    for s in signal_names:
        columns.append(f"signal_{s} (1pt)")
    columns.append("signal_subtotal")
    columns.append("queried_packages_count")
    columns.append("declared_intents_count")
    columns.append("surveillance_subtotal")
    columns.append("bonus_accessibility_service (1pt)")
    columns.append("bonus_exfiltration (1pt)")
    columns.append("bonus_subtotal")
    columns.append("raw_total")

    breakdown_path = os.path.join(str(output_dir), "score_breakdown.csv")
    with open(breakdown_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()

        for b in all_breakdowns:
            row = {
                "app_name": b["app_name"],
                "package_name": b["package_name"],
            }
            for s in signal_names:
                row[f"signal_{s} (1pt)"] = b.get(f"signal_{s}", 0)
            row["signal_subtotal"] = b["signal_subtotal"]
            row["queried_packages_count"] = b["queried_packages_count"]
            row["declared_intents_count"] = b["declared_intents_count"]
            row["surveillance_subtotal"] = b["surveillance_subtotal"]
            row["bonus_accessibility_service (1pt)"] = b["bonus_accessibility_service"]
            row["bonus_exfiltration (1pt)"] = b["bonus_exfiltration"]
            row["bonus_subtotal"] = b["bonus_subtotal"]
            row["raw_total"] = b["raw_total"]

            writer.writerow(row)

    print(f"Score breakdown CSV: {breakdown_path}")


CSV_COLUMNS = [
    "app_name", "package_name", "query_method", "method_detail",
    "num_queried_packages", "num_declared_intents", "queried_package_list", "declared_intent_list",
    "uses_getInstalledPackages", "uses_getInstalledApplications",
    "uses_queryIntentActivities", "exfiltration_pattern_detected",
    "destination_urls", "sdks_detected", "sdks_querying_packages",
    # Layer 4
    "risk_categories", "privacy_risk_score",
    "wifi_collection", "wifi_code_confirmed",
    "contact_harvesting", "contact_code_confirmed",
    "sms_reading", "sms_code_confirmed",
    "call_log_access", "call_log_code_confirmed",
    "device_fingerprinting", "device_id_code_confirmed",
    "location_tracking", "location_code_confirmed",
    "bluetooth_scanning", "bluetooth_code_confirmed",
    "calendar_access", "calendar_code_confirmed",
    "clipboard_access", "clipboard_code_confirmed",
    "accessibility_abuse", "accessibility_code_confirmed",
    "screen_capture", "screen_capture_code_confirmed",
    "queries_work_apps", "queries_lending_apps", "queries_ecommerce_apps",
    # Layer 5
    "ab_test_sdks", "ab_test_code",
    "ctx_network_in_api", "ctx_battery_in_api",
    "ctx_device_in_headers", "ctx_time_based_logic",
    "dark_fake_urgency", "dark_fake_scarcity", "dark_confirm_shaming",
    "dark_exit_interception", "dark_forced_continuity", "dark_nagging_permission",
    "dark_pattern_count",
    "retarget_cart_abandonment", "retarget_uninstall_tracking",
    "retarget_re_engagement", "retarget_location_triggered",
    "pricing_surge_dynamic", "pricing_personalized", "pricing_anchoring",
    "business_logic_summary",
    # Metadata
    "target_sdk", "all_permissions", "apk_file_date",
]


def _cast_csv_row(row):
    """Cast CSV string values back to native types (int, bool, str)."""
    INT_FIELDS = {"num_queried_packages", "num_declared_intents", "privacy_risk_score", "dark_pattern_count"}
    BOOL_FIELDS = {
        "uses_getInstalledPackages", "uses_getInstalledApplications",
        "uses_queryIntentActivities", "exfiltration_pattern_detected",
        "wifi_collection", "wifi_code_confirmed",
        "contact_harvesting", "contact_code_confirmed",
        "sms_reading", "sms_code_confirmed",
        "call_log_access", "call_log_code_confirmed",
        "device_fingerprinting", "device_id_code_confirmed",
        "location_tracking", "location_code_confirmed",
        "bluetooth_scanning", "bluetooth_code_confirmed",
        "calendar_access", "calendar_code_confirmed",
        "clipboard_access", "clipboard_code_confirmed",
        "accessibility_abuse", "accessibility_code_confirmed",
        "screen_capture", "screen_capture_code_confirmed",
        "ab_test_code",
        "ctx_network_in_api", "ctx_battery_in_api",
        "ctx_device_in_headers", "ctx_time_based_logic",
        "dark_fake_urgency", "dark_fake_scarcity", "dark_confirm_shaming",
        "dark_exit_interception", "dark_forced_continuity", "dark_nagging_permission",
        "retarget_cart_abandonment", "retarget_uninstall_tracking",
        "retarget_re_engagement", "retarget_location_triggered",
        "pricing_surge_dynamic", "pricing_personalized", "pricing_anchoring",
    }
    for key in row:
        if key in INT_FIELDS:
            try:
                row[key] = int(row[key])
            except (ValueError, TypeError):
                row[key] = 0
        elif key in BOOL_FIELDS:
            row[key] = row[key] in ("True", "true", "1", True)
    return row


def load_completed_results(output_path):
    """Load already-analyzed results from an existing CSV. Returns (list of result dicts, set of package_names done)."""
    results = []
    done = set()
    if not os.path.exists(output_path):
        return results, done
    try:
        with open(output_path, "r", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                results.append(_cast_csv_row(row))
                pkg = row.get("package_name", "")
                if pkg:
                    done.add(pkg)
    except Exception:
        return [], set()
    return results, done


def append_result_to_csv(output_path, result, write_header=False):
    """Append a single result row to the CSV file."""
    mode = "w" if write_header else "a"
    with open(output_path, mode, newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        if write_header:
            writer.writeheader()
        writer.writerow(result)


def get_package_name_from_apk(apk_path):
    """Quick extraction of package name from APK filename (before full analysis)."""
    stem = apk_path.stem
    if "_" in stem:
        stem = stem.split("_")[0]
    return stem


CODE_ONLY_FIELDS = {
    # Layer 2
    "uses_getInstalledPackages", "uses_getInstalledApplications",
    "uses_queryIntentActivities", "exfiltration_pattern_detected",
    "destination_urls",
    # Layer 3
    "sdks_detected", "sdks_querying_packages",
    # Layer 4 code-confirmed
    "wifi_code_confirmed", "contact_code_confirmed", "sms_code_confirmed",
    "call_log_code_confirmed", "device_id_code_confirmed",
    "location_code_confirmed", "bluetooth_code_confirmed",
    "calendar_code_confirmed", "clipboard_code_confirmed",
    "accessibility_code_confirmed", "screen_capture_code_confirmed",
    # Layer 5
    "ab_test_sdks", "ab_test_code",
    "ctx_network_in_api", "ctx_battery_in_api",
    "ctx_device_in_headers", "ctx_time_based_logic",
    "dark_fake_urgency", "dark_fake_scarcity", "dark_confirm_shaming",
    "dark_exit_interception", "dark_forced_continuity", "dark_nagging_permission",
    "dark_pattern_count",
    "retarget_cart_abandonment", "retarget_uninstall_tracking",
    "retarget_re_engagement", "retarget_location_triggered",
    "pricing_surge_dynamic", "pricing_personalized", "pricing_anchoring",
    "business_logic_summary",
}


def analyze_code_only(apk_path, existing_row, output_dir=None):
    """Run only jadx decompilation (Layers 2-5), skip manifest. Merges into existing_row."""
    pkg = existing_row.get("package_name", apk_path.stem)
    print(f"\n{'='*60}")
    print(f"Code analysis: {pkg}")
    print(f"{'='*60}")

    code_evidence = None
    sdk_evidence = None
    privacy_evidence = None
    ab_evidence = None
    biz_evidence = None

    with tempfile.TemporaryDirectory() as work_dir:
        print("  [jadx] Decompiling code...")
        jadx_dir = decompile_code(apk_path, work_dir)
        java_files = collect_java_files(jadx_dir)

        if not java_files:
            print("  [WARN] jadx produced no output, skipping code analysis")
            return existing_row

        print(f"  [jadx] Got {len(java_files)} Java files")

        # Layer 2: Code patterns
        print("  [2/5] Scanning enumeration APIs...")
        code_results, code_evidence = search_code_patterns_with_evidence(jadx_dir, java_files)
        existing_row["uses_getInstalledPackages"] = code_results["uses_getInstalledPackages"]
        existing_row["uses_getInstalledApplications"] = code_results["uses_getInstalledApplications"]
        existing_row["uses_queryIntentActivities"] = code_results["uses_queryIntentActivities"]
        existing_row["exfiltration_pattern_detected"] = code_results["exfiltration_pattern_detected"]
        existing_row["destination_urls"] = "; ".join(code_results["destination_urls"][:20])

        apis_found = []
        if code_results["uses_getInstalledPackages"]: apis_found.append("getInstalledPackages")
        if code_results["uses_getInstalledApplications"]: apis_found.append("getInstalledApplications")
        if code_results["uses_queryIntentActivities"]: apis_found.append("queryIntentActivities")
        print(f"  -> API calls found: {', '.join(apis_found) or 'None'}")
        if code_results["exfiltration_pattern_detected"]:
            print("  -> [!] Exfiltration pattern detected")

        # Layer 3: SDK detection
        print("  [3/5] Detecting SDKs...")
        detected_sdks, sdks_querying, sdk_evidence = detect_sdks_with_evidence(jadx_dir)
        existing_row["sdks_detected"] = "; ".join(sorted(detected_sdks.values()))
        existing_row["sdks_querying_packages"] = "; ".join(sorted(sdks_querying))
        print(f"  -> SDKs found: {len(detected_sdks)}")
        if detected_sdks:
            print(f"  -> SDKs: {', '.join(sorted(detected_sdks.values()))}")
        if sdks_querying:
            print(f"  -> SDKs querying packages: {', '.join(sdks_querying)}")

        # Layer 4: Privacy code patterns
        print("  [4/5] Scanning privacy signals in code...")
        code_signals, privacy_evidence = scan_privacy_code_with_evidence(java_files, jadx_dir)
        existing_row["wifi_code_confirmed"] = code_signals.get("wifi_ssid_collection", False)
        existing_row["contact_code_confirmed"] = code_signals.get("contact_reading", False)
        existing_row["sms_code_confirmed"] = code_signals.get("sms_reading", False)
        existing_row["call_log_code_confirmed"] = code_signals.get("call_log_reading", False)
        existing_row["device_id_code_confirmed"] = code_signals.get("device_id_collection", False)
        existing_row["location_code_confirmed"] = code_signals.get("location_collection", False)
        existing_row["bluetooth_code_confirmed"] = code_signals.get("bluetooth_scanning", False)
        existing_row["calendar_code_confirmed"] = code_signals.get("calendar_reading", False)
        existing_row["clipboard_code_confirmed"] = code_signals.get("clipboard_access", False)
        existing_row["accessibility_code_confirmed"] = code_signals.get("accessibility_abuse", False)
        existing_row["screen_capture_code_confirmed"] = code_signals.get("screen_capture", False)

        confirmed = []
        signal_map = {
            "WiFi SSID": (existing_row.get("wifi_collection"), existing_row["wifi_code_confirmed"]),
            "Contacts": (existing_row.get("contact_harvesting"), existing_row["contact_code_confirmed"]),
            "SMS": (existing_row.get("sms_reading"), existing_row["sms_code_confirmed"]),
            "Call logs": (existing_row.get("call_log_access"), existing_row["call_log_code_confirmed"]),
            "Device IDs": (existing_row.get("device_fingerprinting"), existing_row["device_id_code_confirmed"]),
            "Location": (existing_row.get("location_tracking"), existing_row["location_code_confirmed"]),
            "Bluetooth": (existing_row.get("bluetooth_scanning"), existing_row["bluetooth_code_confirmed"]),
            "Calendar": (existing_row.get("calendar_access"), existing_row["calendar_code_confirmed"]),
            "Clipboard": (False, existing_row["clipboard_code_confirmed"]),
            "Accessibility": (existing_row.get("accessibility_abuse"), existing_row["accessibility_code_confirmed"]),
        }
        for name, (perm, code) in signal_map.items():
            if perm and code: confirmed.append(f"{name} [P+C]")
            elif code: confirmed.append(f"{name} [C]")
            elif perm: confirmed.append(f"{name} [P]")
        if confirmed:
            print(f"  -> Privacy signals: {', '.join(confirmed)}")

        # Recompute privacy score with code signals
        raw_score, _ = compute_privacy_score(existing_row)
        existing_row["privacy_risk_score"] = raw_score
        print(f"  -> Privacy risk score (raw): {raw_score}")

        # Layer 5: Business logic & dark patterns
        print("  [5/5] Scanning business logic & dark patterns...")

        ab_sdks, ab_code, ab_evidence = detect_ab_testing_with_evidence(jadx_dir, java_files)
        existing_row["ab_test_sdks"] = "; ".join(ab_sdks)
        existing_row["ab_test_code"] = ab_code
        if ab_sdks or ab_code:
            parts = []
            if ab_sdks: parts.append(f"SDKs: {', '.join(ab_sdks)}")
            if ab_code: parts.append("custom feature flags")
            print(f"  -> A/B testing: {'; '.join(parts)}")

        biz, biz_evidence = scan_business_logic_with_evidence(java_files, jadx_dir)

        existing_row["ctx_network_in_api"] = "network_state_in_api" in biz["context_signals"]
        existing_row["ctx_battery_in_api"] = "battery_state_in_api" in biz["context_signals"]
        existing_row["ctx_device_in_headers"] = "device_info_in_headers" in biz["context_signals"]
        existing_row["ctx_time_based_logic"] = "time_based_logic" in biz["context_signals"]
        if biz["context_signals"]:
            print(f"  -> Context signals in APIs: {', '.join(biz['context_signals'].keys())}")

        existing_row["dark_fake_urgency"] = "fake_urgency_timer" in biz["dark_patterns"]
        existing_row["dark_fake_scarcity"] = "fake_scarcity" in biz["dark_patterns"]
        existing_row["dark_confirm_shaming"] = "confirm_shaming" in biz["dark_patterns"]
        existing_row["dark_exit_interception"] = "exit_interception" in biz["dark_patterns"]
        existing_row["dark_forced_continuity"] = "forced_continuity" in biz["dark_patterns"]
        existing_row["dark_nagging_permission"] = "nagging_permission" in biz["dark_patterns"]
        existing_row["dark_pattern_count"] = len(biz["dark_patterns"])
        if biz["dark_patterns"]:
            print(f"  -> [!] Dark patterns: {', '.join(biz['dark_patterns'].keys())}")

        existing_row["retarget_cart_abandonment"] = "cart_abandonment" in biz["retargeting"]
        existing_row["retarget_uninstall_tracking"] = "uninstall_tracking" in biz["retargeting"]
        existing_row["retarget_re_engagement"] = "re_engagement" in biz["retargeting"]
        existing_row["retarget_location_triggered"] = "location_triggered" in biz["retargeting"]
        if biz["retargeting"]:
            print(f"  -> Retargeting: {', '.join(biz['retargeting'].keys())}")

        existing_row["pricing_surge_dynamic"] = "surge_dynamic_pricing" in biz["pricing_patterns"]
        existing_row["pricing_personalized"] = "personalized_pricing" in biz["pricing_patterns"]
        existing_row["pricing_anchoring"] = "price_anchoring" in biz["pricing_patterns"]
        if biz["pricing_patterns"]:
            print(f"  -> [!] Pricing patterns: {', '.join(biz['pricing_patterns'].keys())}")

        summary_parts = []
        if ab_sdks or ab_code: summary_parts.append("A/B testing")
        if biz["context_signals"]: summary_parts.append(f"ctx:{','.join(biz['context_signals'].keys())}")
        if biz["dark_patterns"]: summary_parts.append(f"dark:{','.join(biz['dark_patterns'].keys())}")
        if biz["retargeting"]: summary_parts.append(f"retarget:{','.join(biz['retargeting'].keys())}")
        if biz["pricing_patterns"]: summary_parts.append(f"pricing:{','.join(biz['pricing_patterns'].keys())}")
        existing_row["business_logic_summary"] = "; ".join(summary_parts)

    # Write findings file (manifest_findings from existing CSV data)
    if output_dir:
        # Build minimal manifest_findings from existing_row data
        manifest_findings = {
            "permissions_by_risk": {},
            "other_permissions": [],
            "queried_packages": [p.strip() for p in existing_row.get("queried_package_list", "").split(";") if p.strip()],
            "declared_intents": [],
            "raw_queries_xml": "",
        }
        perms_str = existing_row.get("all_permissions", "")
        if perms_str:
            perms = [p.strip() for p in perms_str.split(";") if p.strip()]
            all_risk = set()
            for category, cat_perms in PRIVACY_PERMISSION_MAP.items():
                matched = [p for p in perms if p in cat_perms]
                if matched:
                    manifest_findings["permissions_by_risk"][category] = matched
                    all_risk.update(matched)
            manifest_findings["other_permissions"] = [p for p in perms if p not in all_risk]

        manifest_data_for_findings = {
            "target_sdk": existing_row.get("target_sdk", ""),
            "has_accessibility_service": existing_row.get("accessibility_abuse", False),
            "permissions": [p.strip() for p in perms_str.split(";") if p.strip()] if perms_str else [],
        }
        write_findings_file(
            pkg, existing_row.get("app_name", pkg),
            manifest_data_for_findings, manifest_findings,
            code_evidence, sdk_evidence, privacy_evidence,
            ab_evidence, biz_evidence, existing_row, output_dir,
        )

    return existing_row


def main():
    parser = argparse.ArgumentParser(
        description="Analyze APKs for privacy signals, dark patterns, and business logic."
    )
    parser.add_argument("apk_dir", help="Directory containing APK files")
    parser.add_argument("--output", "-o", default=None, help="Output CSV path")
    parser.add_argument("--fresh", action="store_true", help="Ignore previous results, start fresh")
    parser.add_argument("--code-only", action="store_true",
                        help="Skip Layer 1 (manifest). Only run jadx decompilation (Layers 2-5) "
                             "and merge code-level results into existing CSV.")
    parser.add_argument("--findings-only", action="store_true",
                        help="Generate findings .txt files from existing CSV + manifest XMLs. "
                             "No decompilation, no scanning — just writes the reports.")
    parser.add_argument("--app", action="append", default=None,
                        help="Only process these package names (can be repeated). "
                             "Works with all modes.")
    parser.add_argument("--skip", action="append", default=None,
                        help="Skip these package names (can be repeated).")
    parser.add_argument("--update-findings", action="store_true",
                        help="Decompile apps and update findings .txt files with code snippets. "
                             "Does NOT touch the CSV.")
    args = parser.parse_args()

    check_prerequisites()

    apk_dir = Path(args.apk_dir)
    if not apk_dir.is_dir():
        print(f"ERROR: {apk_dir} is not a directory")
        sys.exit(1)

    # Determine output path early (needed for resume check)
    output_path = args.output
    if output_path is None:
        script_dir = Path(__file__).parent
        output_dir = script_dir / "output"
        output_dir.mkdir(exist_ok=True)
        output_path = str(output_dir / "results.csv")
    else:
        output_dir = Path(os.path.dirname(os.path.abspath(output_path)))
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    # Load previous results for resume
    previous_results = []
    already_done = set()
    if not args.fresh:
        previous_results, already_done = load_completed_results(output_path)
        if already_done:
            print(f"[RESUME] Found {len(already_done)} previously analyzed app(s) in {output_path}")

    # --- UPDATE-FINDINGS MODE ---
    # Decompile apps and write findings .txt with code snippets. CSV is NOT touched.
    if args.update_findings:
        if not previous_results:
            # Still load CSV even with --fresh, since we need the result dicts
            previous_results, already_done = load_completed_results(output_path)
        if not previous_results:
            print(f"ERROR: --update-findings requires an existing CSV. No results at {output_path}")
            sys.exit(1)

        # Build package -> row lookup
        pkg_to_row = {r["package_name"]: r for r in previous_results}

        # Discover APKs
        apk_dir = Path(args.apk_dir)
        all_apks = sorted(apk_dir.glob("*.apk")) + sorted(apk_dir.glob("*.apkm"))
        app_filter = set(args.app) if args.app else None
        skip_filter = set(args.skip) if args.skip else None

        targets = []
        for apk_path in all_apks:
            fname_pkg = get_package_name_from_apk(apk_path)
            if skip_filter and fname_pkg in skip_filter:
                continue
            if app_filter and fname_pkg not in app_filter:
                continue
            targets.append(apk_path)

        print(f"Decompiling {len(targets)} app(s) to update findings files with code evidence...\n")

        for i, apk_path in enumerate(targets):
            fname_pkg = get_package_name_from_apk(apk_path)
            row = pkg_to_row.get(fname_pkg, {})
            pkg = row.get("package_name", fname_pkg)
            print(f"  [{i+1}/{len(targets)}] {pkg}")

            code_evidence = None
            sdk_evidence = None
            privacy_evidence = None
            ab_evidence = None
            biz_evidence = None

            with tempfile.TemporaryDirectory() as work_dir:
                # Decompile code only — no manifest needed, findings file already has it
                print("    [1/2] Decompiling code...")
                jadx_dir = decompile_code(apk_path, work_dir)
                java_files = collect_java_files(jadx_dir)

                if java_files:
                    print(f"    [2/2] Extracting code evidence ({len(java_files)} files)...")
                    _, code_evidence = search_code_patterns_with_evidence(jadx_dir, java_files)
                    _, _, sdk_evidence = detect_sdks_with_evidence(jadx_dir)
                    _, privacy_evidence = scan_privacy_code_with_evidence(java_files, jadx_dir)
                    _, _, ab_evidence = detect_ab_testing_with_evidence(jadx_dir, java_files)
                    _, biz_evidence = scan_business_logic_with_evidence(java_files, jadx_dir)
                else:
                    print("    [2/2] No code found (jadx failed)")

            append_code_evidence(
                pkg, code_evidence, sdk_evidence, privacy_evidence,
                ab_evidence, biz_evidence, row, str(output_dir),
            )

        print(f"\nDone. Findings files updated in {output_dir}/findings/")
        print("CSV was NOT modified.")
        return

    # --- FINDINGS-ONLY MODE ---
    if args.findings_only:
        if not previous_results:
            print(f"ERROR: --findings-only requires an existing CSV. No results at {output_path}")
            sys.exit(1)

        # Look for manifest XMLs in /tmp/manifest_peek/{app_name}/
        manifest_base = Path("/tmp/manifest_peek")
        print(f"Generating findings files for {len(previous_results)} app(s)...")
        generated = 0
        for row in previous_results:
            pkg = row.get("package_name", "")
            app_name = row.get("app_name", pkg)
            if not pkg:
                continue

            # Build manifest_findings from CSV data + manifest XML if available
            manifest_findings = {
                "permissions_by_risk": {},
                "other_permissions": [],
                "queried_packages": [],
                "declared_intents": [],
                "raw_queries_xml": "",
            }

            # Try to find manifest XML in manifest_peek dirs
            # Match by package name parts or app folder names
            decoded_dir = None
            if manifest_base.is_dir():
                for d in manifest_base.iterdir():
                    manifest_path = d / "AndroidManifest.xml"
                    if manifest_path.exists():
                        try:
                            tree = ET.parse(str(manifest_path))
                            root = tree.getroot()
                            mpkg = root.get("package", "")
                            if mpkg == pkg:
                                decoded_dir = str(d)
                                break
                        except ET.ParseError:
                            continue

            # Parse permissions from CSV
            perms_str = row.get("all_permissions", "")
            perms = [p.strip() for p in perms_str.split(";") if p.strip()] if perms_str else []

            if decoded_dir:
                # Full manifest findings from XML
                manifest_data = {"permissions": perms, "queried_packages": []}
                qp_str = row.get("queried_package_list", "")
                if qp_str:
                    manifest_data["queried_packages"] = [p.strip() for p in qp_str.split(";") if p.strip()]
                manifest_findings = collect_manifest_findings(decoded_dir, manifest_data)
            else:
                # Reconstruct from CSV columns only
                all_risk = set()
                for category, cat_perms in PRIVACY_PERMISSION_MAP.items():
                    matched = [p for p in perms if p in cat_perms]
                    if matched:
                        manifest_findings["permissions_by_risk"][category] = matched
                        all_risk.update(matched)
                manifest_findings["other_permissions"] = [p for p in perms if p not in all_risk]
                qp_str = row.get("queried_package_list", "")
                if qp_str:
                    manifest_findings["queried_packages"] = [p.strip() for p in qp_str.split(";") if p.strip()]

            manifest_data_for_findings = {
                "target_sdk": row.get("target_sdk", ""),
                "has_accessibility_service": row.get("accessibility_abuse", ""),
                "permissions": perms,
            }

            # Update CSV row with full intent list from manifest
            intents = manifest_findings.get("declared_intents", [])
            row["declared_intent_list"] = "; ".join(intents)
            row["num_declared_intents"] = len(intents) if intents else row.get("num_declared_intents", 0)

            write_findings_file(
                pkg, app_name, manifest_data_for_findings, manifest_findings,
                None, None, None, None, None, row, str(output_dir),
            )
            generated += 1
            print(f"  [{generated}/{len(previous_results)}] {pkg}")

        print(f"\nDone. {generated} findings file(s) written to {output_dir}/findings/")
        write_score_breakdown_csv(previous_results, output_dir)
        # Rewrite main CSV with normalized scores + declared_intent_list
        with open(output_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(previous_results)
        return

    apk_files = sorted(apk_dir.glob("*.apk"))
    apkm_files = sorted(apk_dir.glob("*.apkm"))
    total = len(apk_files) + len(apkm_files)
    if total == 0:
        print(f"ERROR: No .apk or .apkm files found in {apk_dir}")
        sys.exit(1)

    print(f"Found {len(apk_files)} APK(s) + {len(apkm_files)} APKM bundle(s) = {total} total")

    # Extract base.apk from .apkm bundles into a persistent folder (reused across runs)
    extract_dir = apk_dir / "extracted"
    extract_dir.mkdir(exist_ok=True)
    extracted_apks = []
    for apkm_path in apkm_files:
        pkg_prefix = apkm_path.name.split("_")[0]
        out_name = f"{pkg_prefix}.apk"
        final_path = extract_dir / out_name
        # Skip extraction if already extracted previously
        if final_path.exists():
            extracted_apks.append(final_path)
            print(f"  Already extracted: {out_name}")
            continue
        try:
            with zipfile.ZipFile(str(apkm_path), "r") as zf:
                names = zf.namelist()
                base_name = None
                for n in names:
                    if n == "base.apk" or n.endswith("/base.apk"):
                        base_name = n
                        break
                if base_name is None:
                    for n in names:
                        if n.endswith(".apk") and "config." not in n and "split_" not in n:
                            base_name = n
                            break
                if base_name is None:
                    for n in names:
                        if n.endswith(".apk"):
                            base_name = n
                            break
                if base_name:
                    zf.extract(base_name, str(extract_dir))
                    extracted_path = extract_dir / base_name
                    os.rename(str(extracted_path), str(final_path))
                    extracted_apks.append(final_path)
                    print(f"  Extracted: {apkm_path.name} -> {out_name}")
                else:
                    print(f"  WARN: No APK found inside {apkm_path.name}")
        except (zipfile.BadZipFile, Exception) as e:
            print(f"  WARN: Failed to extract {apkm_path.name}: {e}")

    all_apks = apk_files + list(extracted_apks)

    # --- APP FILTER ---
    app_filter = set(args.app) if args.app else None
    skip_filter = set(args.skip) if args.skip else None
    if app_filter:
        filtered = []
        for apk_path in all_apks:
            fname_pkg = get_package_name_from_apk(apk_path)
            if fname_pkg in app_filter:
                filtered.append(apk_path)
        print(f"[FILTER] {len(filtered)} of {len(all_apks)} APKs match --app filter")
        all_apks = filtered
    if skip_filter:
        before = len(all_apks)
        all_apks = [a for a in all_apks if get_package_name_from_apk(a) not in skip_filter]
        print(f"[SKIP] Removed {before - len(all_apks)} APK(s), {len(all_apks)} remaining")

    # --- CODE-ONLY MODE ---
    if args.code_only:
        if not previous_results:
            print("ERROR: --code-only requires an existing CSV with Layer 1 results.")
            print(f"No results found at {output_path}")
            sys.exit(1)

        # Build lookup: package_name -> existing row
        pkg_to_row = {}
        for r in previous_results:
            pkg = r.get("package_name", "")
            if pkg:
                pkg_to_row[pkg] = r

        # Build lookup: filename-derived name -> apk_path
        fname_to_apk = {}
        for apk_path in all_apks:
            fname_pkg = get_package_name_from_apk(apk_path)
            fname_to_apk[fname_pkg] = apk_path

        # Find which apps need code analysis (have Layer 1 but no code data yet)
        pending = []
        for pkg, row in pkg_to_row.items():
            # Skip if code analysis already done (any code_confirmed field is True)
            has_code = any(row.get(f, False) for f in CODE_ONLY_FIELDS
                          if isinstance(row.get(f), bool) and row.get(f))
            # Also check sdks_detected and destination_urls as strings
            has_code = has_code or bool(row.get("sdks_detected", ""))
            has_code = has_code or bool(row.get("destination_urls", ""))
            has_code = has_code or bool(row.get("business_logic_summary", ""))

            if has_code:
                print(f"  [skip] {pkg} — code analysis already done")
                continue

            # Find matching APK file
            apk_path = fname_to_apk.get(pkg)
            if apk_path:
                pending.append((pkg, apk_path, row))
            else:
                print(f"  [WARN] No APK file found for {pkg}")

        print(f"\n{len(pending)} app(s) need code analysis, {len(pkg_to_row) - len(pending)} already done\n")

        if not pending:
            print("Nothing to do. All apps already have code analysis.")
            print_summary(previous_results)
            return

        # Run code-only analysis
        for i, (pkg, apk_path, row) in enumerate(pending):
            print(f"  [{i+1}/{len(pending)}]", end="")
            updated_row = analyze_code_only(apk_path, row, output_dir=str(output_dir))
            pkg_to_row[pkg] = updated_row
            # Write full CSV after each app (incremental save)
            all_rows = list(pkg_to_row.values())
            with open(output_path, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(all_rows)
            print(f"  -> Saved ({i+1}/{len(pending)})")

        all_results = list(pkg_to_row.values())
        print(f"\nCSV updated: {output_path}")
        print(f"Code analysis complete for {len(pending)} app(s)\n")
        print_summary(all_results)
        write_score_breakdown_csv(all_results, output_dir)
        # Rewrite main CSV with normalized scores
        with open(output_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(all_results)
        return

    # --- NORMAL MODE ---

    # Filter out already-done APKs (match on filename-derived package name AND actual package_name)
    # When --app is specified, re-analyze those apps even if already done
    pending_apks = []
    for apk_path in all_apks:
        fname_pkg = get_package_name_from_apk(apk_path)
        if app_filter and fname_pkg in app_filter:
            pending_apks.append(apk_path)  # always re-run filtered apps
        elif fname_pkg not in already_done:
            pending_apks.append(apk_path)

    skipped = len(all_apks) - len(pending_apks)
    print(f"\nReady to analyze {len(pending_apks)} APK(s) ({skipped} already done, skipping)\n")

    if not pending_apks and previous_results:
        print("All APKs already analyzed. Printing summary from previous results.\n")
        print_summary(previous_results)
        print(f"\nCSV at: {output_path}")
        return

    # If starting fresh or no previous file, write header
    if not previous_results:
        append_result_to_csv(output_path, {}, write_header=True)
        # Rewrite as header-only file
        with open(output_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
            writer.writeheader()

    # Analyze pending APKs, appending each result immediately
    new_results = []
    for i, apk_path in enumerate(pending_apks):
        print(f"  [{i+1+skipped}/{len(all_apks)}]", end="")
        result = analyze_apk(apk_path, output_dir=str(output_dir))
        new_results.append(result)
        append_result_to_csv(output_path, result)
        print(f"  -> Saved to CSV ({i+1+skipped}/{len(all_apks)} complete)")

    # Combine previous + new for summary
    all_results = previous_results + new_results
    print(f"\nCSV written to: {output_path}")
    print(f"Total: {len(all_results)} apps ({len(previous_results)} resumed + {len(new_results)} new)\n")
    print_summary(all_results)
    write_score_breakdown_csv(all_results, output_dir)
    # Rewrite main CSV with normalized scores
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(all_results)


if __name__ == "__main__":
    main()
