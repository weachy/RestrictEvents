//
// SharedCacheCow.cpp
// Kernel adapter hooking _shared_region_check_np so AppleSystemInfo patches
// are written strictly to private copy-on-write pages of the current task.
//
#include <Headers/kern_api.hpp>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include <mach/vm_map.h>
#include <mach/vm_region.h>
#include <sys/proc.h>

#include "SharedCacheCow.hpp"

namespace {

struct SharedRegionArgs { user_addr_t startAddress; };
static_assert(sizeof(SharedRegionArgs) == 8, "64-bit syscall arg expected");
static_assert(PAGE_SIZE == SharedCacheCow::kPageSize, "Unexpected page size");
static_assert(VM_PROT_COPY == SharedCacheCow::kProtCopy, "Unexpected VM_PROT_COPY");

using FnSharedRegion = int (*)(proc_t, SharedRegionArgs *, int *);
using FnGetTaskMap   = vm_map_t (*)(task_t);
using FnRegionRec    = kern_return_t (*)(vm_map_t, mach_vm_address_t *, mach_vm_size_t *,
                                         natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);
using FnCopyIn       = int (*)(user_addr_t, void *, size_t);
using FnCopyOut      = int (*)(const void *, user_addr_t, size_t);

mach_vm_address_t gOrigSharedRegion;
FnGetTaskMap      gGetTaskMap;
FnRegionRec       gRegionRecurse;
FnCopyIn          gCopyIn;
FnCopyOut         gCopyOut;
IOLock           *gLock;

SharedCacheCow::Rule   gRules[SharedCacheCow::kMaxRules];
size_t                 gRuleCnt;
SharedCacheCow::Target gTargets[SharedCacheCow::kMaxRules];
size_t                 gTargetCnt;
uint64_t               gCachedBase;
bool                   gResolved;
uint32_t               gLogApplied;
uint32_t               gLogFailed;

int vmCopyIn(void *, uint64_t addr, void *dst, size_t len)        { return gCopyIn(addr, dst, len); }
int vmCopyOut(void *, uint64_t addr, const void *src, size_t len) { return gCopyOut(src, addr, len); }
int vmSetProt(void *ctx, uint64_t page, bool isMax, int prot) {
	return vm_protect(static_cast<vm_map_t>(ctx), page, PAGE_SIZE, isMax, prot);
}

bool vmQueryProt(void *ctx, uint64_t page, int &prot, int &maxProt) {
	auto map = static_cast<vm_map_t>(ctx);
	natural_t depth = 0;
	for (unsigned i = 0; i < 16; ++i) {
		mach_vm_address_t region = page;
		mach_vm_size_t size = 0;
		vm_region_submap_short_info_data_64_t info {};
		mach_msg_type_number_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
		if (gRegionRecurse(map, &region, &size, &depth,
		                   reinterpret_cast<vm_region_recurse_info_t>(&info), &count) != KERN_SUCCESS ||
		    count < VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 ||
		    region > page || (page - region) > size || PAGE_SIZE > size - (page - region))
			return false;
		if (!info.is_submap) {
			prot = info.protection;
			maxProt = info.max_protection;
			return true;
		}
		++depth;
	}
	return false;
}

void logStatus(proc_t proc, SharedCacheCow::Status st, const char *err) {
	if (st == SharedCacheCow::Status::Patched &&
	    __atomic_fetch_add(&gLogApplied, 1, __ATOMIC_RELAXED) < 8) {
		SYSLOG("rev", "COW patched AppleSystemInfo for pid %d", proc_pid(proc));
	} else if (st == SharedCacheCow::Status::Error &&
	           __atomic_fetch_add(&gLogFailed, 1, __ATOMIC_RELAXED) < 8) {
		SYSLOG("rev", "COW patch failed for pid %d: %s", proc_pid(proc), err ? err : "unknown");
	}
}

int hookSharedRegionCheck(proc_t proc, SharedRegionArgs *args, int *ret) {
	const int rc = reinterpret_cast<FnSharedRegion>(gOrigSharedRegion)(proc, args, ret);
	if (rc != 0 || !args || !args->startAddress) return rc;

	uint64_t base = 0;
	if (gCopyIn(args->startAddress, &base, sizeof(base)) != 0 || !base) return rc;
	vm_map_t map = gGetTaskMap(current_task());
	if (!map) return rc;

	SharedCacheCow::VmOps vm { map, vmCopyIn, vmCopyOut, vmQueryProt, vmSetProt };
	const char *err = nullptr;

	// Lock-free fast path once offsets are resolved for this boot's cache base.
	if (__atomic_load_n(&gResolved, __ATOMIC_ACQUIRE) && base == gCachedBase) {
		const auto st = SharedCacheCow::commitTargets(vm, base, gTargets, gTargetCnt, err);
		if (st != SharedCacheCow::Status::NoMatch) {
			logStatus(proc, st, err);
			return rc;
		}
	}

	// One-time discovery under gLock.
	static constexpr size_t kScratchSize = SharedCacheCow::kPageSize + SharedCacheCow::kMaxBytes;
	auto *scratch = static_cast<uint8_t *>(IOMalloc(kScratchSize));
	if (!scratch) return rc;

	SharedCacheCow::Status st = SharedCacheCow::Status::NoMatch;
	IOLockLock(gLock);
	if (!__atomic_load_n(&gResolved, __ATOMIC_ACQUIRE) || base != gCachedBase) {
		size_t foundCnt = 0;
		SharedCacheCow::Target found[SharedCacheCow::kMaxRules] {};
		if (SharedCacheCow::discover(vm, base, gRules, gRuleCnt, scratch, kScratchSize, found, foundCnt, err)) {
			memcpy(gTargets, found, sizeof(gTargets));
			gTargetCnt = foundCnt;
			gCachedBase = base;
			__atomic_store_n(&gResolved, true, __ATOMIC_RELEASE);
			SYSLOG("rev", "COW cached %lu AppleSystemInfo target(s)", foundCnt);
			st = SharedCacheCow::commitTargets(vm, base, gTargets, gTargetCnt, err);
		}
	} else {
		st = SharedCacheCow::commitTargets(vm, base, gTargets, gTargetCnt, err);
	}
	IOLockUnlock(gLock);

	IOFree(scratch, kScratchSize);
	logStatus(proc, st, err);
	return rc;
}

} // namespace

void initSharedCacheCow(KernelPatcher &patcher, const SharedCacheCow::Rule *rules, size_t ruleCount) {
	if (!rules || !ruleCount || ruleCount > SharedCacheCow::kMaxRules) return;

	gGetTaskMap    = reinterpret_cast<FnGetTaskMap>(patcher.solveSymbol(KernelPatcher::KernelID, "_get_task_map"));
	patcher.clearError();
	gRegionRecurse = reinterpret_cast<FnRegionRec>(patcher.solveSymbol(KernelPatcher::KernelID, "_mach_vm_region_recurse"));
	patcher.clearError();
	gCopyIn        = reinterpret_cast<FnCopyIn>(patcher.solveSymbol(KernelPatcher::KernelID, "_copyin"));
	patcher.clearError();
	gCopyOut       = reinterpret_cast<FnCopyOut>(patcher.solveSymbol(KernelPatcher::KernelID, "_copyout"));
	patcher.clearError();

	if (!gGetTaskMap || !gRegionRecurse || !gCopyIn || !gCopyOut) {
		SYSLOG("rev", "COW patch disabled: missing kernel VM symbols");
		return;
	}
	gLock = IOLockAlloc();
	if (!gLock) return;

	memcpy(gRules, rules, ruleCount * sizeof(SharedCacheCow::Rule));
	gRuleCnt = ruleCount;

	KernelPatcher::RouteRequest req { "_shared_region_check_np", hookSharedRegionCheck, gOrigSharedRegion };
	if (!patcher.routeMultipleLong(KernelPatcher::KernelID, &req, 1)) {
		patcher.clearError();
		IOLockFree(gLock);
		gLock = nullptr;
		SYSLOG("rev", "COW patch disabled: failed to route _shared_region_check_np");
		return;
	}
	SYSLOG("rev", "COW patch enabled (%lu AppleSystemInfo rule(s))", gRuleCnt);
}
