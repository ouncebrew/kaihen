/*
 * Copyright (c) ouncebrew
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "layeredfs_controller.hpp"

#include <cstdio>
#include <new>
#include <switch/arm/counter.h>
#include "config.hpp"
#include "layeredfs_install_plan.hpp"
#include "layeredfs_snapshot.hpp"
#include "layeredfs_view_prep.hpp"
#include "layeredfs_program_context.hpp"
#include "../../common/result.hpp"
#include "../../common/ro_dmnt.h"
#include "../../layeredfs/program_id.hpp"
#include "../../layeredfs/storage_bindings.hpp"
#include "../../common/sd_writer.hpp"
#include "layeredfs_heap_channel.hpp"

namespace {

/// How long preparing one title's view may take. Checked between stages;
/// past it, the game starts without its view.
constexpr u64 OverlayPreparationBudgetNs = 10000000000ull;
/// How long a launch may stay held before the launch watchdog starts the
/// game without its view. Longer than the preparation budget, which is only
/// checked between stages, so that it catches a stage that blocks.
constexpr u64 LaunchHoldLimitNs = 15000000000ull;
/// Its existence switches LayeredFS off at the next start of HEN.
/// HEN's account of LayeredFS for the user, rewritten when the state changes.
constexpr char LayeredFsStatusPath[] = "/kaihen/layeredfs/status.txt";
constexpr Result FsPathNotFound = MAKERESULT(2, 1); // FS: path not found
constexpr u64 OverlayExitPollNs = 250000000ull;
constexpr u32 ReloadRetireAttempts = 5;
constexpr u64 ReloadRetryNs = 100000000ull;
/// How long after a failure the module folders are written again.
constexpr u64 ModuleFoldersRetryNs = 1000000000ull;
constexpr Result ProcessNotFound = MAKERESULT(15, 1);
constexpr Result OverlayRetireBusy =
    MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
constexpr size_t MaxSystemPremountTitles = 12;
constexpr s32 MaxSystemContentRecords = 8;
/// Keep FS heap headroom reserved for games when pre-mounting or live-reloading
/// system applet views.
constexpr u64 SystemPremountHeapReserve = 0x200000;
constexpr u64 SystemReloadHeapReserve = 0x100000;

enum OverlayStage : u32 {
    OverlayStage_None,
    OverlayStage_Scan,
    OverlayStage_OpenBase = 3, // Keep status values stable after removing the NCM step.
    OverlayStage_Plan,
    OverlayStage_BuildSnapshot,
    OverlayStage_Publish,
    OverlayStage_Done,
    OverlayStage_Retire,
};

struct OverlayPreparationResources {
    LayeredFsLooseCatalog* catalog = nullptr;
    FsStorage base = {};
    Service program_root = {};

    ~OverlayPreparationResources() {
        if (serviceIsActive(&base.s)) fsStorageClose(&base);
        if (serviceIsActive(&program_root)) serviceClose(&program_root);
        delete catalog;
    }
};

} // namespace

LayeredFsController::LayeredFsController(GameArm& game, SmProxy& sm_proxy)
    : game_(game), sm_proxy_(sm_proxy) {}

LayeredFsController::~LayeredFsController() {
    closeInstallation();
}

void LayeredFsController::closeInstallation() {
    delete installation_;
    installation_ = nullptr;
    if (serviceIsActive(&ro_)) serviceClose(&ro_);
}

void LayeredFsController::setFilesystemRoot(Handle fs_root) {
    fs_root_ = fs_root;
}

void LayeredFsController::setConfig(const KaihenConfig& config) {
    enabled_ = config.layeredfs_enabled;
    module_settings_ = {};
    module_settings_.attach = config.modules_attach;
    module_settings_.creport = config.modules_creport;
    static_assert(KaihenMaxGameSections <= LayeredFs::CodeFsModuleOverrideCapacity);
    for (size_t index = 0; index < config.game_count; index++) {
        const KaihenGameSettings& game = config.games[index];
        if (!game.has_attach) continue;
        LayeredFs::CodeFsModuleOverride& entry =
            module_settings_.overrides[module_settings_.override_count++];
        entry = {game.program_id, game.attach, 0};
    }
}

/// Writes the [modules] settings into the resident's CodeFS binding table,
/// before forwarding starts, so that the first code mount already sees them.
Result LayeredFsController::publishModuleSettings(u64 binding_table) {
    const u64 address = binding_table +
        offsetof(LayeredFs::CodeFsBindingTable, modules);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    LayeredFsHeapChannel channel(memory.storage, memory.pointer_offset,
                                 memory.data_offset);
    R_TRY(channel.begin());
    Result result = channel.write(address, &module_settings_,
                                  sizeof(module_settings_));
    if (R_SUCCEEDED(result)) {
        LayeredFs::CodeFsModuleSettings observed = {};
        result = channel.read(address, &observed, sizeof(observed));
        if (R_SUCCEEDED(result) &&
            __builtin_memcmp(&observed, &module_settings_, sizeof(observed)))
            result = MAKERESULT(Module_Libnx, LibnxError_IoError);
    }
    const Result restore = channel.restore();
    return R_FAILED(result) ? result : restore;
}

void LayeredFsController::setModuleFolders(const HenGameModuleFolder* folders, u32 count) {
    static_assert(HEN_MAX_GAME_MODULE_FOLDERS == LayeredFs::CodeFsMaxModuleFolders);
    static_assert(sizeof(HenGameModuleFolder::path) == LayeredFs::CodeFsModuleFolderCapacity);
    module_folders_ = {};
    module_folders_.count = count;
    for (u32 index = 0; index < count; index++)
        __builtin_memcpy(module_folders_.paths[index], folders[index].path,
                         sizeof(folders[index].path));
    module_folders_changed_ = true;
    module_folders_next_ = 0;
}

/// Writes the module folders into the resident's CodeFS binding table. FS may
/// be reading them for a game that starts, so the sequence number is odd
/// meanwhile (readCodeFsModuleFolders).
Result LayeredFsController::publishModuleFolders(u64 binding_table) {
    const u64 address = binding_table +
        offsetof(LayeredFs::CodeFsBindingTable, module_folders);
    constexpr size_t Contents = offsetof(LayeredFs::CodeFsModuleFolders, count);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    LayeredFsHeapChannel channel(memory.storage, memory.pointer_offset,
                                 memory.data_offset);
    R_TRY(channel.begin());
    const u32 writing = module_folders_sequence_ | 1;
    Result result = channel.write(address, &writing, sizeof(writing));
    if (R_SUCCEEDED(result))
        result = channel.write(address + Contents, &module_folders_.count,
                               sizeof(module_folders_) - Contents);
    const u32 written = writing + 1;
    if (R_SUCCEEDED(result))
        result = channel.write(address, &written, sizeof(written));
    if (R_SUCCEEDED(result)) module_folders_sequence_ = written;
    const Result restore = channel.restore();
    if (R_FAILED(restore)) {
        // FS's own pointer is not back in place.
        status_.phase = HenLayeredFsPhase_Unsafe;
        writeStatusFile();
        return restore;
    }
    return result;
}

/// Publishes a change of the module folders once LayeredFS is Ready. While
/// game arming holds Loader, a game is starting: the change is for the next.
void LayeredFsController::stepModuleFolders() {
    if (!module_folders_changed_ || status_.phase != HenLayeredFsPhase_Ready ||
        game_.holdsLoader() || armGetSystemTick() < module_folders_next_)
        return;
    if (R_SUCCEEDED(publishModuleFolders(status_.codefs_binding_table)))
        module_folders_changed_ = false;
    else
        module_folders_next_ = armGetSystemTick() + armNsToTicks(ModuleFoldersRetryNs);
}

void LayeredFsController::setServiceManager(Handle sm_session) {
    sm_session_ = sm_session;
}

bool LayeredFsController::step() {
    retireExitedOverlay();
    stepModuleFolders();
    if (status_.phase == HenLayeredFsPhase_Ready ||
        application_hook_.active()) {
        stepApplicationLaunch();
    }
    if (status_.phase == HenLayeredFsPhase_Unsafe) return false;
    if (installing()) {
        stepInstallation();
        return false;
    }
    return true;
}

bool LayeredFsController::canPause() const {
    return status_.phase != HenLayeredFsPhase_Unsafe && !installing() &&
        !application_hook_.holdingLaunch();
}

bool LayeredFsController::settled() const {
    return status_.phase == HenLayeredFsPhase_Ready ||
        status_.phase == HenLayeredFsPhase_Failed ||
        status_.phase == HenLayeredFsPhase_Unsafe ||
        status_.phase == HenLayeredFsPhase_Disabled ||
        R_FAILED(status_.result);
}

bool LayeredFsController::handoffReady() const {
    return status_.phase == HenLayeredFsPhase_Ready && installation_ &&
        installation_->handoffReady();
}

void LayeredFsController::retireViews() {
    if (!installation_) return;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    if (overlay_process_id_) {
        for (u32 attempt = 0; attempt < ReloadRetireAttempts; attempt++) {
            if (attempt) svcSleepThread(ReloadRetryNs);
            const Result result = installation_->retireGameSnapshots(
                memory.storage, memory.pointer_offset, memory.data_offset);
            if (R_SUCCEEDED(result)) overlay_process_id_ = 0;
            if (result != OverlayRetireBusy) break;
        }
    }
    (void)installation_->reclaimRetiredVersions(
        memory.storage, memory.pointer_offset, memory.data_offset);
}

Result LayeredFsController::remove(HenLayeredFsCarry* carry, bool* changed) {
    *changed = false;
    *carry = carry_;
    if (!installation_) return 0;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    const Result result = installation_->uninstall(
        memory.storage, memory.pointer_offset, memory.data_offset,
        carry, changed);
    if (*changed) {
        status_.phase = HenLayeredFsPhase_Disabled;
        status_.result = result;
        status_.disabled_reason = HenLayeredFsDisabledReason_ReloadNeedsRestart;
    }
    return result;
}

HenLayeredFsStatus LayeredFsController::status() const {
    return status_;
}

HenApplicationLaunchStatus LayeredFsController::launchStatus() const {
    return application_hook_.status();
}

/// Prepares a held application's view and starts the application. PM holds
/// each new application until StartProcess; the launch watchdog starts it
/// instead when this thread takes too long.
void LayeredFsController::stepApplicationLaunch() {
    application_hook_.step(false);
    if (!application_hook_.holdingLaunch()) return;
    if (launch_watchdog_.idle()) launch_watchdog_.arm(LaunchHoldLimitNs);

    // Only this launch goes without its view: the preparation already
    // recorded TimedOut when it lost publication to the watchdog, and later
    // launches are prepared as usual.
    if (launch_watchdog_.fired()) {
        application_hook_.finishStartedElsewhere(
            launch_watchdog_.firedProcess(), launch_watchdog_.firedResult());
        launch_watchdog_.disarm();
        return;
    }
    if (!application_hook_.readyToResume()) return;

    const HenApplicationLaunchStatus launch = application_hook_.status();
    launch_watchdog_.setProcess(launch.process_id);
    if (launch.process_id != last_prepared_process_) {
        last_prepared_process_ = launch.process_id;
        const Result result = prepareApplicationOverlay(launch.program_id);
        const HenApplicationLaunchStatus observed =
            application_hook_.status();
        const bool published = R_SUCCEEDED(result) &&
            observed.overlay_stage == OverlayStage_Publish;
        application_hook_.recordOverlay(
            R_SUCCEEDED(result) ? OverlayStage_Done : observed.overlay_stage,
            result, observed.overlay_files, published);
        if (published) overlay_process_id_ = launch.process_id;
        checkHealth();
    }

    // A preparation failure always resumes the native process. When the
    // watchdog started it meanwhile, the next pass ends the launch.
    if (!launch_watchdog_.claimResume()) return;
    application_hook_.step(true);
    if (application_hook_.holdingLaunch()) {
        launch_watchdog_.resumeFailed();
    } else {
        launch_watchdog_.disarm();
    }
}

bool LayeredFsController::installing() const {
    switch (status_.phase) {
    case HenLayeredFsPhase_Ready:
    case HenLayeredFsPhase_Failed:
    case HenLayeredFsPhase_Unsafe:
    case HenLayeredFsPhase_Disabled:
        return false;
    default:
        return game_.canInstallLayeredFs() &&
            R_SUCCEEDED(status_.result);
    }
}

void LayeredFsController::retireExitedOverlay() {
    if (!installation_) return;
    const bool needs_exit_retire = overlay_process_id_ != 0;
    const bool needs_reclaim = installation_->hasRetiredWork();
    if (!needs_exit_retire && !needs_reclaim) return;
    // A launch that waits for the parked Loader keeps PM from answering.
    if (game_.holdsLoader()) return;
    if (status_.phase != HenLayeredFsPhase_Ready &&
        status_.phase != HenLayeredFsPhase_Disabled)
        return;

    const u64 now = armGetSystemTick();
    if (now < next_overlay_exit_check_) return;
    next_overlay_exit_check_ = now + armNsToTicks(OverlayExitPollNs);

    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    if (needs_exit_retire) {
        u64 program_id = 0;
        if (pmdmntGetProgramId(&program_id, overlay_process_id_) ==
            ProcessNotFound) {
            const Result result = installation_->retireGameSnapshots(
                memory.storage, memory.pointer_offset, memory.data_offset);
            if (R_SUCCEEDED(result)) {
                overlay_process_id_ = 0;
            } else if (result != OverlayRetireBusy) {
                overlay_process_id_ = 0;
                const HenApplicationLaunchStatus status =
                    application_hook_.status();
                application_hook_.recordOverlay(
                    OverlayStage_Retire, result, status.overlay_files,
                    false);
            }
            checkHealth();
            return;
        }
    }

    if (needs_reclaim && status_.phase == HenLayeredFsPhase_Ready) {
        (void)installation_->reclaimRetiredVersions(
            memory.storage, memory.pointer_offset, memory.data_offset);
        checkHealth();
    }
}

Result LayeredFsController::prepareApplicationOverlay(u64 program_id) {
    if (status_.phase != HenLayeredFsPhase_Ready ||
        !installation_ || !LayeredFs::isApplicationProgramId(program_id))
        return 0;

    const u64 deadline = armGetSystemTick() +
        armNsToTicks(OverlayPreparationBudgetNs);
    OverlayPreparationResources resources;
    resources.catalog = new (std::nothrow) LayeredFsLooseCatalog;
    if (!resources.catalog)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    application_hook_.recordOverlay(OverlayStage_Scan, 0, 0);
    const LayeredFs::SdTreeScanResult scan =
        installation_->scanLooseFiles(program_id, resources.catalog);
    if (scan.status != LayeredFs::SdTreeScanStatus::Success)
        return scan.fs_result ? scan.fs_result :
            MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const u32 file_count = static_cast<u32>(resources.catalog->count());
    application_hook_.recordOverlay(OverlayStage_Scan, 0, file_count);
    LayeredFs::RomfsImageLayout image = {};
    const bool has_image = installation_->describeRomfsImage(program_id,
                                                             &image);
    const bool image_replaces =
        has_image && installation_->romfsImageReplaces(program_id);
    last_folder_id_ = LayeredFs::contentsFolderId(program_id);
    last_loose_files_ = file_count;
    last_has_image_ = has_image;
    last_image_parts_ = static_cast<u32>(image.part_count);
    last_image_replaces_ = image_replaces;
    writeStatusFile();
    // A title with only a romfs.bin has no loose files but still gets a view.
    if (!file_count && !has_image) return 0;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(OverlayStage_OpenBase, 0, file_count);
    const ounce::RetainedMemoryConfig& channel = game_.memoryChannel();
    GameMemory process_memory(channel, ro_.session,
                              game_.filesystemProcessHandle());
    Result result = process_memory.begin();
    if (R_FAILED(result)) return result;
    result = openGameRomfs(process_memory, &resources.program_root,
                           &resources.base);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(OverlayStage_Plan, 0, file_count);
    LayeredFsPreparedRomfs prepared = {};
    result = planLayeredFsRomfs(&resources.base, &prepared);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) return KERNELRESULT(TimedOut);

    application_hook_.recordOverlay(
        OverlayStage_BuildSnapshot, 0, file_count);
    // Reclaim any retired applet or previous-game extents before allocating
    // the launching game's snapshot.
    const Result reclaim_rc = installation_->reclaimRetiredVersions(
        channel.storage, channel.pointer_offset, channel.data_offset);
    if (!installation_->memoryChannelSafe()) {
        checkHealth(reclaim_rc);
        return R_FAILED(reclaim_rc) ? reclaim_rc
                                    : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }
    LayeredFsSnapshot* snapshot = nullptr;
    result = buildLayeredFsSnapshot(
        *installation_, program_id, *resources.catalog,
        has_image ? &image : nullptr, image_replaces, prepared,
        &resources.base, 0x2000, &snapshot);
    if (R_FAILED(result)) return result;
    if (armGetSystemTick() >= deadline) {
        installation_->discardSnapshot(snapshot);
        return KERNELRESULT(TimedOut);
    }

    if (!launch_watchdog_.claimPublication()) {
        installation_->discardSnapshot(snapshot);
        return KERNELRESULT(TimedOut);
    }
    application_hook_.recordOverlay(
        OverlayStage_Publish, 0, static_cast<u32>(snapshot->input_count));
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    return installation_->publishLooseSnapshot(
        memory.storage, memory.pointer_offset, memory.data_offset,
        &resources.base, snapshot);
}

/// Opens the held game's RomFS as FS gives it to the game, with its update
/// applied. Each route gets a fresh clone of the FS root, since a clone
/// becomes a domain for the identity swap.
Result LayeredFsController::openGameRomfs(GameMemory& memory,
                                          Service* program_root,
                                          FsStorage* storage) {
    constexpr LayeredFsGameRomfsRoute routes[] = {
        LayeredFsGameRomfsRoute::ProgramIndexZero,
        LayeredFsGameRomfsRoute::CurrentProcess,
    };
    Result result = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    for (const LayeredFsGameRomfsRoute route : routes) {
        if (serviceIsActive(program_root)) serviceClose(program_root);
        Handle clone = INVALID_HANDLE;
        result = cmifCloneCurrentObject(fs_root_, &clone);
        if (R_FAILED(result)) return result;
        serviceCreate(program_root, clone);

        result = layeredFsOpenRetainedGameRomfs(
            program_root, memory, &ro_,
            game_.filesystemProcessHandle(), game_.memoryChannel(),
            game_.filesystemDomainTable(),
            application_hook_.status().process_id, route, storage);
        if (R_SUCCEEDED(result)) {
            application_hook_.recordOverlayRoute(static_cast<u32>(route));
            return 0;
        }
    }
    return result;
}

/// Opens a Switch 2 system applet's stock native RomFS via NCM + fsp-srv
/// cmd 206 (OpenDataStorageByPath, filesystem_type=1). Path-backed storages
/// bypass the open_current/open_program/open_indexed hooks, so reloading an
/// already-mounted applet always reads its unmodified base RomFS.
Result LayeredFsController::openSystemRomfs(u64 program_id,
                                            FsStorage* storage) {
    if (!storage || fs_root_ == INVALID_HANDLE ||
        !LayeredFs::isSystemAppletProgramId(program_id))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (sm_session_ == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    *storage = {};

    Service root = {};
    serviceCreate(&root, fs_root_);
    root.own_handle = false;

    Handle ncm_handle = INVALID_HANDLE;
    R_TRY(sm_proxy_.openService("ncm", &ncm_handle));
    Service ncm = {};
    serviceCreate(&ncm, ncm_handle);

    const u8 sys_storage_id = static_cast<u8>(NcmStorageId_BuiltInSystem);
    NcmContentMetaDatabase database = {};
    NcmContentStorage content_storage = {};
    Result result = serviceDispatchIn(&ncm, 5, sys_storage_id,
        .out_num_objects = 1,
        .out_objects = &database.s);
    if (R_SUCCEEDED(result)) {
        result = serviceDispatchIn(&ncm, 4, sys_storage_id,
            .out_num_objects = 1,
            .out_objects = &content_storage.s);
    }

    NcmContentMetaKey meta_key = {};
    if (R_SUCCEEDED(result)) {
        result = ncmContentMetaDatabaseGetLatestContentMetaKey(
            &database, &meta_key, program_id);
    }

    NcmContentInfo infos[MaxSystemContentRecords] = {};
    s32 info_count = 0;
    if (R_SUCCEEDED(result)) {
        result = ncmContentMetaDatabaseListContentInfo(
            &database, &info_count, infos, MaxSystemContentRecords,
            &meta_key, 0);
    }

    bool opened = false;
    if (R_SUCCEEDED(result) && info_count > 0 &&
        info_count <= MaxSystemContentRecords) {
        result = MAKERESULT(Module_Libnx, LibnxError_NotFound);
        for (s32 index = 0; index < info_count; index++) {
            if (infos[index].content_type != NcmContentType_Program ||
                infos[index].id_offset != 0)
                continue;
            char path[FS_MAX_PATH] = {};
            const Result path_rc = ncmContentStorageGetPath(
                &content_storage, path, sizeof(path),
                &infos[index].content_id);
            if (R_FAILED(path_rc)) {
                result = path_rc;
                continue;
            }
            const u8 attr = static_cast<u8>(infos[index].attr & 15);
            const struct {
                u8 attributes;
                u8 pad[3];
                u32 filesystem_type;
            } input = {attr, {}, 1};
            static_assert(sizeof(input) == 8);
            result = serviceDispatchIn(&root, 206, input,
                .buffer_attrs = {SfBufferAttr_HipcPointer | SfBufferAttr_In},
                .buffers = {{path, sizeof(path)}},
                .out_num_objects = 1,
                .out_objects = &storage->s);
            if (R_SUCCEEDED(result)) {
                opened = true;
                break;
            }
        }
    }

    if (serviceIsActive(&content_storage.s))
        ncmContentStorageClose(&content_storage);
    if (serviceIsActive(&database.s))
        ncmContentMetaDatabaseClose(&database);
    serviceClose(&ncm);
    return opened ? 0 : (R_FAILED(result) ? result :
        MAKERESULT(Module_Libnx, LibnxError_NotFound));
}

Result LayeredFsController::reloadSystemTitleView(u64 program_id) {
    if (!LayeredFs::isSystemAppletProgramId(program_id))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    if (status_.phase != HenLayeredFsPhase_Ready || !installation_)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    if (application_hook_.holdingLaunch())
        return KAIHEN_RESULT_PLUGIN_BUSY;
    return reloadSystemTitleViewInternal(program_id, SystemReloadHeapReserve);
}

Result LayeredFsController::reloadSystemTitleViewInternal(
    u64 program_id, u64 min_heap_reserve) {
    if (status_.phase != HenLayeredFsPhase_Ready || !installation_ ||
        !LayeredFs::isSystemAppletProgramId(program_id))
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);

    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    const Result pre_reclaim = installation_->reclaimRetiredVersions(
        memory.storage, memory.pointer_offset, memory.data_offset);
    if (!installation_->memoryChannelSafe()) {
        checkHealth(pre_reclaim);
        return R_FAILED(pre_reclaim) ? pre_reclaim
                                     : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    OverlayPreparationResources resources;
    resources.catalog = new (std::nothrow) LayeredFsLooseCatalog;
    if (!resources.catalog)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    const LayeredFs::SdTreeScanResult scan =
        installation_->scanLooseFiles(program_id, resources.catalog);
    if (scan.status != LayeredFs::SdTreeScanStatus::Success)
        return scan.fs_result ? scan.fs_result :
            MAKERESULT(Module_Libnx, LibnxError_BadInput);
    const u32 file_count = static_cast<u32>(resources.catalog->count());
    LayeredFs::RomfsImageLayout image = {};
    const bool has_image = installation_->describeRomfsImage(program_id,
                                                             &image);
    const bool image_replaces =
        has_image && installation_->romfsImageReplaces(program_id);

    // If all RomFS mods were removed from SD, unmount this applet's persistent
    // view cleanly while preserving every other active view.
    if (!file_count && !has_image) {
        const Result rc = installation_->removePersistentView(
            memory.storage, memory.pointer_offset, memory.data_offset,
            program_id);
        Result post_reclaim = 0;
        if (R_SUCCEEDED(rc)) {
            post_reclaim = installation_->reclaimRetiredVersions(
                memory.storage, memory.pointer_offset, memory.data_offset);
        }
        checkHealth(R_FAILED(rc) ? rc : post_reclaim);
        if (!installation_->memoryChannelSafe())
            return R_FAILED(post_reclaim) ? post_reclaim
                                          : MAKERESULT(Module_Libnx, LibnxError_BadInput);
        return rc;
    }

    // Keep persistent applet views bounded so games always retain room in
    // MaxMountedViews. Replacing an existing persistent view is always allowed.
    if (!installation_->hasPersistentView(program_id) &&
        installation_->persistentViewCount() >= MaxSystemPremountTitles) {
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);
    }

    // Reserve extra room for the 4 KiB overlay table alongside min_heap_reserve.
    const u64 snapshot_reserve = min_heap_reserve + 0x2000;
    if (installation_->remainingVersionBytes() < snapshot_reserve)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    Result result = openSystemRomfs(program_id, &resources.base);
    if (R_FAILED(result)) return result;

    LayeredFsPreparedRomfs prepared = {};
    result = planLayeredFsRomfs(&resources.base, &prepared);
    if (R_FAILED(result)) return result;

    LayeredFsSnapshot* snapshot = nullptr;
    result = buildLayeredFsSnapshot(
        *installation_, program_id, *resources.catalog,
        has_image ? &image : nullptr, image_replaces, prepared,
        &resources.base, snapshot_reserve, &snapshot);
    if (R_FAILED(result)) return result;

    result = installation_->publishPersistentSnapshot(
        memory.storage, memory.pointer_offset, memory.data_offset,
        &resources.base, snapshot);
    Result post_reclaim = 0;
    if (R_SUCCEEDED(result)) {
        post_reclaim = installation_->reclaimRetiredVersions(
            memory.storage, memory.pointer_offset, memory.data_offset);
    }
    checkHealth(R_FAILED(result) ? result : post_reclaim);
    if (!installation_->memoryChannelSafe())
        return R_FAILED(post_reclaim) ? post_reclaim
                                      : MAKERESULT(Module_Libnx, LibnxError_BadInput);
    return result;
}

void LayeredFsController::premountSystemTitles() {
    if (system_premounted_ || status_.phase != HenLayeredFsPhase_Ready ||
        !installation_)
        return;
    system_premounted_ = true;

    constexpr size_t MaxSystemModScanFolders = 32;
    u64 ids[MaxSystemModScanFolders] = {};
    size_t count = 0;
    if (R_FAILED(installation_->listSystemModFolders(
            ids, MaxSystemModScanFolders, &count)))
        return;

    for (size_t index = 0; index < count; index++) {
        if (status_.phase != HenLayeredFsPhase_Ready) break;
        if (installation_->persistentViewCount() >= MaxSystemPremountTitles)
            break;
        if (installation_->remainingVersionBytes() < SystemPremountHeapReserve)
            break;
        // A failing or ExeFS-only applet mod folder is skipped without
        // blocking remaining applets or game arming.
        (void)reloadSystemTitleViewInternal(ids[index],
                                            SystemPremountHeapReserve);
    }
}

Result LayeredFsController::prepareInstallation() {
    if (fs_root_ == INVALID_HANDLE || sm_session_ == INVALID_HANDLE)
        return MAKERESULT(Module_Libnx, LibnxError_NotInitialized);
    installation_ = new (std::nothrow) LayeredFsInstallation;
    if (!installation_)
        return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    Handle ro_handle = INVALID_HANDLE;
    R_TRY(sm_proxy_.openService("ro:dmnt", &ro_handle));
    serviceCreate(&ro_, ro_handle);

    Handle patch_root = INVALID_HANDLE;
    R_TRY(cmifCloneCurrentObject(fs_root_, &patch_root));
    Result patch_result = serviceDispatch(&ro_,
        RoAdoptPatchFilesystemCommand,
        .in_num_handles = 1,
        .in_handles = {patch_root});
    svcCloseHandle(patch_root);
    // RO keeps the filesystem that a HEN before a reload gave it.
    if (patch_result != MAKERESULT(Module_Libnx, LibnxError_AlreadyInitialized))
        R_TRY(patch_result);

    Handle ncm_handle = INVALID_HANDLE;
    R_TRY(sm_proxy_.openService("ncm", &ncm_handle));
    const Result result = installation_->prepare(
        &ro_, game_.filesystemProcessHandle(), fs_root_,
        ncm_handle, game_.filesystemDomainTable(), carry_);
    svcCloseHandle(ncm_handle);
    R_TRY(result);
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    return installation_->clearReusedRegion(
        memory.storage, memory.pointer_offset, memory.data_offset);
}

void LayeredFsController::failInstallation(Result result) {
    status_.result = result;
    if (installation_ &&
        status_.phase == HenLayeredFsPhase_Preparing) {
        status_.failure_step =
            static_cast<u64>(installation_->prepareStep());
    }
    if (installation_) {
        const Result restore = installation_->restoreNativeEntries();
        if (R_FAILED(restore) || !installation_->memoryChannelSafe()) {
            status_.phase = HenLayeredFsPhase_Unsafe;
            if (R_FAILED(restore)) status_.result = restore;
            writeStatusFile();
            return;
        }
    }
    // Preserve the operation that failed. A nonzero result stops later
    // installation steps; replacing the phase with Failed would discard the
    // only useful location for a failure in the public status reply.
    writeStatusFile();
}

/// Turns mods off for the rest of this boot. Launches stop being held once
/// the current one is released, and views already bound stay until their
/// games exit.
void LayeredFsController::disable(HenLayeredFsDisabledReason reason,
                                  Result result) {
    if (status_.phase == HenLayeredFsPhase_Disabled ||
        status_.phase == HenLayeredFsPhase_Unsafe)
        return;
    status_.phase = HenLayeredFsPhase_Disabled;
    status_.result = result;
    status_.disabled_reason = reason;
    writeStatusFile();
}

/// After Ready, failures only clear flags in the installation. This turns
/// them into the status: an untrusted memory channel is Unsafe, as at boot;
/// a stopped publication disables mods.
void LayeredFsController::checkHealth(Result failure_result) {
    if (!installation_) return;
    if (status_.phase != HenLayeredFsPhase_Ready &&
        status_.phase != HenLayeredFsPhase_Disabled)
        return;
    if (!installation_->memoryChannelSafe()) {
        status_.phase = HenLayeredFsPhase_Unsafe;
        writeStatusFile();
        return;
    }
    if (installation_->publicationDisabled()) {
        disable(HenLayeredFsDisabledReason_PublicationFailed,
                failure_result ? failure_result
                               : application_hook_.status().overlay_result);
    }
}

/// Writes one line that says whether mods are on, and if not, why.
void LayeredFsController::writeStatusFile() const {
    char text[256];
    const HenLayeredFsStatus& status = status_;
    int length = 0;
    switch (status.phase) {
    case HenLayeredFsPhase_Ready:
        // Where the last game's mods were looked for, so that a misnamed
        // folder shows here.
        if (!last_folder_id_) {
            length = std::snprintf(text, sizeof(text), "LayeredFS: on\n");
        } else {
            char image[80] = "";
            if (last_has_image_ && last_image_parts_) {
                std::snprintf(image, sizeof(image), ", romfs.bin in %u part%s",
                              static_cast<unsigned>(last_image_parts_),
                              last_image_parts_ == 1 ? "" : "s");
            } else if (last_has_image_) {
                std::snprintf(image, sizeof(image), ", romfs.bin");
            }
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: on\nLast game: mods read from "
                "sdmc:/kaihen/contents/%016lx/ (%u loose RomFS files%s%s)\n",
                last_folder_id_, static_cast<unsigned>(last_loose_files_),
                image,
                last_image_replaces_ ? ", replacing the game's RomFS" : "");
        }
        break;
    case HenLayeredFsPhase_Unsafe:
        length = std::snprintf(text, sizeof(text),
            "LayeredFS: off. FS could not be restored safely (result 0x%x); "
            "restart the console before launching games.\n",
            static_cast<unsigned>(status.result));
        break;
    case HenLayeredFsPhase_Disabled:
        switch (status.disabled_reason) {
        case HenLayeredFsDisabledReason_UserSwitch:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off, because [layeredfs] enabled = 0 in sdmc:%s.\n",
                KaihenConfigPath);
            break;
        case HenLayeredFsDisabledReason_PublicationFailed:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off. Giving a game its mods failed "
                "(result 0x%x).\n", static_cast<unsigned>(status.result));
            break;
        case HenLayeredFsDisabledReason_ReloadNeedsRestart:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off after reloading kaiHEN. Restart the console "
                "to use mods.\n");
            break;
        default:
            length = std::snprintf(text, sizeof(text),
                "LayeredFS: off (result 0x%x).\n",
                static_cast<unsigned>(status.result));
            break;
        }
        break;
    default:
        length = std::snprintf(text, sizeof(text),
            "LayeredFS: off. Installing it failed in step %u "
            "(result 0x%x).\n", static_cast<unsigned>(status.phase),
            static_cast<unsigned>(status.result));
        break;
    }
    if (length <= 0) return;
    const size_t size = static_cast<size_t>(length) < sizeof(text) ?
        static_cast<size_t>(length) : sizeof(text) - 1;

    // The status is for the user; HEN does not depend on writing it.
    SdWriter writer;
    if (R_SUCCEEDED(writer.begin(fs_root_, LayeredFsStatusPath, size)) &&
        R_SUCCEEDED(writer.write(text, size)))
        writer.finish();
}

void LayeredFsController::stepInstallation() {
    Result result = 0;
    const ounce::RetainedMemoryConfig& memory = game_.memoryChannel();
    switch (status_.phase) {
    case HenLayeredFsPhase_Waiting: {
        if (!enabled_) {
            disable(HenLayeredFsDisabledReason_UserSwitch, 0);
            return;
        }
        if (carry_.state == HenLayeredFsCarryState_Unusable) {
            disable(HenLayeredFsDisabledReason_ReloadNeedsRestart, 0);
            return;
        }
        status_.phase = HenLayeredFsPhase_Preparing;
        result = prepareInstallation();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_InstallingTail;
        break;
    }
    case HenLayeredFsPhase_InstallingTail:
        result = installation_->installTail();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_GrowingHeap;
        break;
    case HenLayeredFsPhase_GrowingHeap:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_StagingImage;
        break;
    case HenLayeredFsPhase_StagingImage:
        result = installation_->stageMapped(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_CleaningImage;
        break;
    case HenLayeredFsPhase_CleaningImage:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_MappingCode;
        break;
    case HenLayeredFsPhase_MappingCode:
        result = installation_->mapResident(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_TestingCode;
        break;
    case HenLayeredFsPhase_TestingCode:
        result = installation_->pulse();
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_VerifyingCode;
        break;
    case HenLayeredFsPhase_VerifyingCode:
        result = installation_->verifyMapped(
            memory.storage, memory.pointer_offset, memory.data_offset);
        if (R_SUCCEEDED(result))
            status_.phase = HenLayeredFsPhase_Activating;
        break;
    case HenLayeredFsPhase_Activating:
        // Launches are held only once LayeredFS is Ready, and never without
        // the watchdog that bounds the hold.
        result = launch_watchdog_.start();
        if (R_SUCCEEDED(result))
            result = publishModuleSettings(
                installation_->plan()->codefs_binding_table);
        // An earlier HEN's list may still be there.
        if (R_SUCCEEDED(result))
            result = publishModuleFolders(
                installation_->plan()->codefs_binding_table);
        if (R_SUCCEEDED(result))
            result = installation_->activateForwarding();
        if (R_SUCCEEDED(result)) {
            const LayeredFsInstallPlan* plan = installation_->plan();
            result = game_.setLayeredFsBindingTable(
                plan->codefs_binding_table);
            if (R_SUCCEEDED(result)) {
                status_.codefs_binding_table =
                    plan->codefs_binding_table;
                status_.phase = HenLayeredFsPhase_Ready;
                premountSystemTitles();
                writeStatusFile();
            }
        }
        break;
    default:
        return;
    }
    if (R_FAILED(result)) failInstallation(result);
}
