# Jio STB Security, "Install Unknown Apps" Greyout & USB/Factory Loader Analysis (`25.1.9` vs `11.3.46`)

Verified directly against extracted firmware images and APKs on `E:\jiostb-project`:
- **`25.1.9` (`JMSC200A` / A/B):** `E:\jiostb-project\jmsc200a_25.1.9_extracted` (`ro.build.display.id=JioSTB-JMSC200A-25.1.9`, `ro.build.version.base_os=JioOS-2.0`)
- **`11.3.46` (`S002C_346` / `JHSC200` / `franklin_sdmc`):** `E:\jiostb-project\S002C_346_11.3.46.zip` (`793,653,970` bytes) -> `E:\jiostb-project\s002c_346_11.3.46_extracted` (`ro.build.display.id=STB-JHSC200-11.3.46`, `persist.iwedia.jio.flavor=fota`)

---

## 1. Why the "Install Unknown Apps" Toggle Is Greyed Out (Mouse / Keyboard / Remote)

### Quick UI Note (Why None of Mouse, Keyboard, or Remote Work)
In both builds, `DroidTvSettings.apk` (`res/layout/leanback_preference_widget_switch.xml`) defines the `<Switch>` widget itself with:
- `focusable="False"`
- `clickable="False"`

This is normal AndroidX `SwitchPreference` behavior: the `<Switch>` never receives clicks directly; the entire preference row handles input and toggles the switch — **unless** `Preference.setEnabled(false)` is called on the row. When `setEnabled(false)` is active, Android renders the row greyed out and ignores mouse clicks, keyboard Enter/Space, and remote `DPAD_CENTER` events.

### Comparison Between `11.3.46` and `25.1.9`

| Firmware | Where It Is Locked | Mechanism |
| :--- | :--- | :--- |
| **`11.3.46`** (`S002C_346`) | **`DroidTvSettings.apk` UI itself** (hardcoded) | `ExternalSources.bindPreference()` bypasses `canChange()` and unconditionally passes `false` (`const/4 v1, #0`) to `Preference.setEnabled(false)` for every app row. |
| **`25.1.9`** (`JMSC200A`) | **`UserManager` restriction (`no_install_unknown_sources`) + `TR069.apk` MDM** | `ExternalSources.bindPreference()` calls `canChange()`, which returns `false` whenever `UserManager.getUserRestrictionSource("no_install_unknown_sources", ...)` is System (`1`), Device Owner (`2`), or Profile Owner (`4`). |

---

### Deep-Dive: `11.3.46` (`DroidTvSettings.apk`)
In `11.3.46`, `com.android.tv.settings.device.apps.specialaccess.ExternalSources` still contains the helper method `canChange()`, **but `bindPreference()` was modified not to call it**:

```
ExternalSources.bindPreference()  [11.3.46 DroidTvSettings.apk]
  @004c invoke ExternalSources->getPreferenceSummary
  @0054 invoke Preference->setSummary
  @005a const/4 v1, #0                              <-- Hardcoded false!
  @005c invoke Preference->setEnabled(v1)
  @0062 return
```

Meanwhile, `JioTR069Client.apk` and `TR069ClientService.apk` in `11.3.46` contain **no** `no_install_unknown_sources` or `addUserRestriction` calls. Every toggle on the "Install unknown apps" screen is permanently disabled at compile time in the Settings UI.

---

### Deep-Dive: `25.1.9` (`DroidTvSettings.apk` + `TR069.apk`)
In `25.1.9`, `ExternalSources.bindPreference()` dynamically calls `canChange(entry)`:

```
ExternalSources.bindPreference()  [25.1.9 DroidTvSettings.apk]
  @005a invoke ExternalSources->canChange
  @0062 invoke Preference->setEnabled
```

1. **`ExternalSources.canChange()` (`25.1.9`):**
   Calls `UserManager.get(ctx).getUserRestrictionSource("no_install_unknown_sources", UserHandle.getUserHandleForUid(entry.info.uid))` and returns `false` if the restriction source is:
   - `1` (`USER_RESTRICTION_SOURCE_SYSTEM`) -> summary `"Disabled"` (`0x7f100287`)
   - `2` (`USER_RESTRICTION_SOURCE_DEVICE_OWNER`) -> summary `"Disabled by admin"` (`0x7f100288`)
   - `4` (`USER_RESTRICTION_SOURCE_PROFILE_OWNER`) -> summary `"Disabled by admin"` (`0x7f100288`)
2. **`SecurityFragment.refresh()` (`DroidTvSettings.apk`):**
   Also disables the parent `unknown_sources` item (`mUnknownSourcesPref.setEnabled(!isUnknownSourcesBlocked())`), where `isUnknownSourcesBlocked()` checks `UserManager.hasUserRestriction("no_install_unknown_sources")`.
3. **Platform Defaults vs. Active MDM Policy (`25.1.9`):**
   - `framework-res.apk` (`config_defaultFirstUserRestrictions`) is empty (`[]`) in both builds.
   - `SettingsProvider.apk` defines `def_install_non_market_apps = bool(False)`, which is deprecated in Android 11 and only migrated to `no_install_unknown_sources` during pre-O OS upgrades (`UpgradeController.onUpgradeLocked`).
   - **Active enforcement comes from `TR069.apk` (`com.jio.tr069client`):**
     - Registers `com.jio.tr069client.broadcast.TRDeviceAdminReceiver` and wraps `DevicePolicyManager` inside `com.jio.tr069client.devicepolicy.MDMFeatures`.
     - **Inverted method naming in `MDMFeatures`:**
       - `MDMFeatures.enableunknownsource()` -> calls `DevicePolicyManager.addUserRestriction(compName, "no_install_unknown_sources")` (**locks/greys out** unknown sources).
       - `MDMFeatures.disableunknownsource()` -> calls `DevicePolicyManager.clearUserRestriction(compName, "no_install_unknown_sources")` (**unlocks** unknown sources).
     - `SetParamData.set_accesscontralparams()` maps TR-069 ACS parameter `Device.JioSTB.Security.AccessControl.InstallUnknownSources`:
       - If `DeviceUtil.isValueTrue(paraValue)` (`"1"` or `"true"`) -> calls `MDMFeatures.disableunknownsource()` (clears restriction).
       - Otherwise (`"0"` / `"false"`) -> calls `MDMFeatures.enableunknownsource()` (enforces restriction -> greyed out across the UI).
     - (Note: `TR069.apk` `DeviceDefault.updateParamValues()` initializes the local DB entry to `"1"` before ACS `SetParameterValues` updates it, and `Utility.getDeviceOwner()` reads `Settings.Secure` `"CURRENT_DEVICE_OWNER"`, logging to `Device.JioSTB.Security.DeviceOwner`.)

> **Why ADB installs (`adb install`) still work on a rooted/unlocked box:** `no_install_unknown_sources` blocks app-initiated installs (`REQUEST_INSTALL_PACKAGES` checked in `PackageManagerService.canRequestPackageInstallsInternal()`), not `adb install` from shell (`UID 2000`/`0`) unless `no_debugging_features` is also applied.

---

## 2. Hidden "Factory Setup" (`/sdcard/Factory_app`) USB APK Loader (`25.1.9` & `11.3.46`)

Verified across both [JioSettings.apk (`25.1.9`)](file:///E:/jiostb-project/analysis_25_1_9/JioSettings.apk) and [JioSettings.apk (`11.3.46`)](file:///E:/jiostb-project/analysis_11_3_46/JioSettings.apk) (`classes3.dex` is byte-for-byte identical, SHA-256 prefix `2ba14792724b3bb1`):

### A. Unlock Key Sequence (`DetailsFragment.dispatchKeyEvent`)
1. Open Jio Settings -> About / Details (`DetailsFragment`).
2. Within a **4-second** reset window (`Handler.postDelayed(..., 4000)` resets `keyCombination = ""` and `keyCodeTime = false`), press **`KEYCODE_DPAD_CENTER` (`23`) 10 times**:
   - `KeyEvent.getAction() == ACTION_UP` (`1`) is logged; keycodes `19` (`DPAD_UP`) and `20` (`DPAD_DOWN`) are ignored.
   - All other keycodes are concatenated onto `keyCombination`.
   - When `keyCombination == "23232323232323232323"`, it logs `"activate show hidden options"` and calls `MainActivity.Companion.setShowHiddenOptions(true)`.
3. **Menus revealed by `isShowHiddenOptions() == true`:**
   - **System Settings (`MenuUtilsKt.getSysSettingsPageMenu()`):**
     - **Factory Setup** (`0x7f130129`, `R.string.factory_setup`)
     - **Android Setting** (`0x7f130043`, `R.string.android_setting` -> `SystemSettingsFragment.launchAndroidSetting()` launches `com.android.tv.settings/.MainSettings`)
   - **Applications (`MenuUtilsKt.getApplicationsPageMenus()`):**
     - **Other System Apps** (`0x7f13028e`, `R.string.other_system_app`)
   - **Network (`ConnectedWifiFragment.setupPreferredBandMenu()`):**
     - Preferred Wi-Fi band selector option.

### B. USB Copy & Signature-Checked Installation Flow
Clicking **Factory Setup** invokes `SystemSettingsFragment.handleOnMenuClick()` -> `SystemSettingsFragment.openAndTestFactorySetup()`:
1. **USB Enumeration (`UtilsKt.getExternalStorage()`):**
   - Scans mounted external storage volumes (`VolumeInfo.getState() == 2` or `3`); if empty, shows toast `"USB not found"`.
2. **File Copy (`ApplicationUtilKt.copyFileFromUSBtoExternal(ctx, usbPath, "factory_apps")`):**
   - Reads `<usb>/factory_apps/`.
   - Skips directories, blank filenames, macOS AppleDouble files starting with `"._"`, and anything not ending in `".apk"`.
   - Copies matching `.apk` files into `/sdcard/Factory_app` (`ApplicationUtilKt.getFactoryAppsFileDir()`).
3. **Signature Check & Silent Install (`ApplicationUtilKt.checkFactoryApps()`):**
   - Calls `getSettingCertificate()` (SHA-256 of `JioSettings.apk`'s own signing certificate).
   - For each APK in `/sdcard/Factory_app`, shows `"Total <N> app installation in progress please wait for few seconds"`, extracts package name (`getPackageNameFromApk`), and runs `isAppSignedWithCertificate(apkFile, settingCert)`:
     - Parses JAR entries inside `META-INF/` via `JarFile` and compares each certificate's `getCertificateSHA256(cert.getEncoded())` against `getSettingCertificate()`.
     - **Match:** Logs `"checkFactoryApps: apk is certified to install"`; if not already installed, calls `installApk()` (`PackageInstaller.createSession` / `Session.commit`).
     - **Mismatch (unsigned or third-party signed APK):** Logs `"checkFactoryApps: apk is not certified to install"` and **skips installation**.

### C. Signing Certificates Observed (Why Third-Party APKs Are Rejected)
- **`25.1.9` (`JioSettings.apk`):**
  - Subject: `C=IN, ST=MH, L=Mumbai, O=Jio Platforms, OU=Jio, CN=JioHybridSTB, emailAddress=support@ril.com`
  - SHA-256: `4F:3E:76:51:3E:11:7F:12:DB:D3:BE:C2:87:E5:FE:D1:32:2D:F0:2F:04:5F:BA:E9:4F:F1:B2:84:7C:61:99:06`
- **`11.3.46` (`JioSettings.apk`):**
  - Subject: `C=CN, ST=JiangSu, L=NanJing, O=Company, OU=Department, CN=Your Name`
  - SHA-256: `D1:3E:7E:04:4D:65:3B:58:29:0A:19:86:B9:35:8C:C9:8B:DA:C6:6A:BE:E2:15:FA:52:00:6D:65:59:C9:23:CE`

---

## 3. Other Factory / USB Loaders Compared (`25.1.9` vs `11.3.46`)

| Component | `25.1.9` (`JMSC200A`) | `11.3.46` (`S002C_346`) |
| :--- | :--- | :--- |
| **`com.jio.factorytest` permissions XML** | Removed | Present at `/system/etc/permissions/jio_factorytest_permissions.xml` (`INSTALL_PACKAGES`, `DELETE_PACKAGES`), though no `com.jio.factorytest` APK is bundled in the image |
| **`bb_factory` string hit in APKs** | False positive (`Landroidx/emoji2/text/flatbuffer/FlatBufferBuilder;->bb_factory`) | Same false positive |
| **USB OTA Service APK** | `/system/priv-app/JioUsbUpdate` (`JioUsbUpdate.apk`): `UsbMountReceiver` (`MEDIA_MOUNTED`) + `UsbBroadcastReceiver` (`USB_DEVICE_ATTACHED` -> MTP phone scan for `Download` / path) for `forced_update.zip` or `vmx_update.zip` -> `/cache/ota_package_ab` (gated by `TrDowngradeEnableReceiver` on `com.tr069.download.DOWNGRADE_ENABLED`) | `/system/priv-app/UpdateService` (`UpdateService.apk`): `USBAttachDetachReceiver` -> `UpdateManager` checks `forced_update.zip` -> `/cache/recovery/update.zip` (also gated by `com.tr069.download.DOWNGRADE_ENABLED`); also includes `UsbBenchmarkService.apk` (`com.iwedia.usbbenchmarkservice`) |
| **Recovery / Boot Factory Hooks** | `boot.img` `librecovery_ui_ext.so` checks `/udisk/factory_update_param.aml`, `/sdcard/factory_update_param.aml`, `ubootenv.var.testmode`; `vendor/etc/init/hw/init.amlogic.rc` runs `/mnt/vendor/tee/factoryreset.sh` on boot completion | `recovery.img` checks `/sdcard/forced_update_recovery.zip`, `/sdcard/factory_update_param.aml`, `/udisk/factory_update_param.aml`, `ubootenv.var.testmode`; `vendor/etc/init/init.sdmc.rc` runs `ytkeycheck.sh` / `IDburn_e.rc` |

---

## 4. Mock-ACS Fix Applied (`mock_acs.py`, `25.1.9`)

Per Section 1's `MDMFeatures` mapping, added a candidate to `jio-fota-toolkit/mock_acs.py`'s `candidates` list (alongside `USBDebugging`) that pushes:

```
Device.JioSTB.Security.AccessControl.InstallUnknownSources = "true" / "1"   (xsd:boolean + xsd:string, both JSTB/JioSTB roots)
```

This matches `SetParamData.set_accesscontralparams()`'s `isValueTrue()` branch -> `MDMFeatures.disableunknownsource()` -> `DevicePolicyManager.clearUserRestriction(compName, "no_install_unknown_sources")`.

**Correction note:** an earlier pass in this project mistakenly targeted `Device.JioSTB.Security.AccessControl` (missing the `.InstallUnknownSources` leaf) with value `"false"`/`"0"` — which, per the semantics documented in Section 1 above, would actually have called `enableunknownsource()` and *enforced* the restriction instead of clearing it. Fixed before being tested against a live box; not verified live yet.

### Independent re-confirmation of Section 2 (Factory_app cert-check)
A separate subagent pass this session, re-extracting `JioSettings.apk` fresh from `system.img` and disassembling `classes3.dex`'s `ApplicationUtilKt` class independently, reached the same conclusion as Section 2 above: `getSettingCertificate()` reads `JioSettings`' own live installed signature (not a bundled asset/hash), so `isAppSignedWithCertificate()` only passes for APKs signed with Jio's actual release key for that firmware build. No bypass found. (Matches this doc's Section 2.C signing-certificate comparison.)

### Why the Android unlock app doesn't need to fix this itself
`DevicePolicyManager.clearUserRestriction()` can only be called by the registered Device Owner admin component (`TR069.apk`'s `TRDeviceAdminReceiver`), not by an unprivileged/Shizuku-privileged app. The unlock app (`JioADBUnlocker`) has no API path to clear `no_install_unknown_sources` directly — the fix has to go through TR-069 (mock-ACS pushing the parameter above), letting `TR069.apk`'s own existing code call `clearUserRestriction` on its own authority. This also confirms Section 1's note that `adb install` bypasses this restriction entirely regardless of its state, since it's not gated through `REQUEST_INSTALL_PACKAGES`/`PackageManagerService.canRequestPackageInstallsInternal()`.

---

## 5. Complementary Per-App Install Permission (`post_adb_setup.py`)

Section 4's fix clears the **system-wide** `no_install_unknown_sources` `UserManager` restriction via TR-069/mock-ACS. Separately, `post_adb_setup.py` (the post-unlock "1-click setup" script, also shipped in the hardened cross-platform GUI toolkit) already grants the **per-app** `REQUEST_INSTALL_PACKAGES` appop to each installer-capable app it sets up (Aptoide TV, TV Bro, etc.) via:

```
adb shell appops set <package> REQUEST_INSTALL_PACKAGES allow
```

This is the Android `PackageManagerService.canRequestPackageInstallsInternal()` check that gates whether a *specific app* (not `adb`/`pm install`, which bypass this entirely) can act as an installer — distinct from, and complementary to, the system-level restriction Section 4 clears. Both pieces were already in place; no additional fix was needed here.

This same `mock_acs.py` fix and `post_adb_setup.py` logic also ship in the private companion repo, [`jiostb-private`](https://github.com/krishnasen2401/jiostb-private), which packages the full toolkit (plus extra material: firmware catalog, OTA analysis, an isolated hotspot-toolkit, and the untouched original-release lab) into a hardened, obfuscated, single-file cross-platform GUI build (Windows/Linux/macOS via Nuitka).
