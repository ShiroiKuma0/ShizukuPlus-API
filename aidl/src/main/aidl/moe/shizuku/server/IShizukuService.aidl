package moe.shizuku.server;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuApplication;
import moe.shizuku.server.IShizukuServiceConnection;
import af.shizuku.server.IVirtualMachineManager;
import af.shizuku.server.IStorageProxy;
import af.shizuku.server.IAICorePlus;
import af.shizuku.server.IAIAutomationBridge;
import af.shizuku.server.IWindowManagerPlus;
import af.shizuku.server.IContinuityBridge;
import af.shizuku.server.IOverlayManagerPlus;
import af.shizuku.server.INetworkGovernorPlus;
import af.shizuku.server.IActivityManagerPlus;
import af.shizuku.server.IStatusBarGovernorPlus;
import af.shizuku.server.IPackageGovernorPlus;
import af.shizuku.server.IDisplayTunerPlus;
import af.shizuku.server.IAppInspector;
import af.shizuku.server.IPrivilegedDataSource;
import af.shizuku.server.IBackupRestorePlus;
import af.shizuku.server.IApkPatcher;
import af.shizuku.server.IDeviceControlPlus;
import af.shizuku.server.ITaskManagerPlus;

interface IShizukuService {

    int getVersion() = 2;

    int getUid() = 3;

    int checkPermission(String permission) = 4;

    IRemoteProcess newProcess(in String[] cmd, in String[] env, in String dir) = 7;

    String getSELinuxContext() = 8;

    String getSystemProperty(in String name, in String defaultValue) = 9;

    void setSystemProperty(in String name, in String value) = 10;

    int addUserService(in IShizukuServiceConnection conn, in Bundle args) = 11;

    int removeUserService(in IShizukuServiceConnection conn, in Bundle args) = 12;

    void requestPermission(int requestCode) = 14;

    boolean checkSelfPermission() = 15;

    // Renumbered off 16. AIDL wire code = FIRST_CALL_TRANSACTION + id, and FIRST_CALL_TRANSACTION is
    // 1, so declared id 16 answered to wire 17 — the same code Shizuku.java's attachApplicationV13
    // sends as a hand-written raw transaction. Service.onTransact now intercepts 17 before the stub
    // sees it, which hides the collision; leaving the declaration on 16 would leave the trap in place
    // for whoever next adds a path that reaches the stub with code 17.
    // NEVER declare ids 13 or 16 in this interface: their wire codes (14 and 17) are the two raw
    // attach codes.
    //
    // Parked at 500, far above upstream's growth path. It first landed on 122, and upstream then
    // claimed 122-128 for getStatusBarGovernorPlus()..getApkPatcher() in a single day (r2386-r2397).
    // A rebase merged both sides cleanly and produced a DUPLICATE id 122 with no conflict marker,
    // so the only warning was aidl failing later. Keep this id well clear of the block upstream is
    // still appending to; the wire code is private to this fork, so any free id is safe.
    boolean shouldShowRequestPermissionRationale() = 500;

    void attachApplication(in IShizukuApplication application,in Bundle args) = 17;

    void exit() = 100;

    void attachUserService(in IBinder binder, in Bundle options) = 101;

    oneway void dispatchPackageChanged(in Intent intent) = 102;

    boolean isHidden(int uid) = 103;

    oneway void dispatchPermissionConfirmationResult(int requestUid, int requestPid, int requestCode, in Bundle data) = 104;

    int getFlagsForUid(int uid, int mask) = 105;

    void updateFlagsForUid(int uid, int mask, int value) = 106;

    IVirtualMachineManager getVirtualMachineManager() = 107;

    IStorageProxy getStorageProxy() = 108;

    IAICorePlus getAICorePlus() = 109;

    IWindowManagerPlus getWindowManagerPlus() = 110;

    IContinuityBridge getContinuityBridge() = 111;

    void updatePlusFeatureEnabled(String key, boolean enabled) = 112;

    void setPlusSetting(String key, String value) = 116;

    IOverlayManagerPlus getOverlayManagerPlus() = 113;

    INetworkGovernorPlus getNetworkGovernorPlus() = 114;

    IActivityManagerPlus getActivityManagerPlus() = 115;

    void elevateApp(String packageName) = 117;

    List<String> getRecentLogs() = 118;

    String getPlusSetting(String key) = 119;

    boolean isPlusFeatureEnabled(String key) = 120;

    void registerAIAutomationBridge(in IAIAutomationBridge bridge) = 121;

    IStatusBarGovernorPlus getStatusBarGovernorPlus() = 122;

    IPackageGovernorPlus getPackageGovernorPlus() = 123;

    IDisplayTunerPlus getDisplayTunerPlus() = 124;

    IAppInspector getAppInspector() = 125;

    IPrivilegedDataSource getPrivilegedDataSource() = 126;

    IBackupRestorePlus getBackupRestorePlus() = 127;

    IApkPatcher getApkPatcher() = 128;

    IDeviceControlPlus getDeviceControlPlus() = 129;

    ITaskManagerPlus getTaskManagerPlus() = 130;
 }
