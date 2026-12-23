#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <vector>

#include "../RestrictEvents/SharedCacheCow.hpp"

namespace {

constexpr uint64_t kBase = 0x7ff800000000ULL;
constexpr size_t   kCacheSize = 0x10000;
constexpr size_t   kImgOff = 0x2000;
constexpr size_t   kStrOff = 0x4000;
constexpr size_t   kStrLen = 0x2000;
constexpr size_t   kConstOff = 0x6000;
constexpr size_t   kConstLen = 0x1000;

constexpr size_t kNameOff = 0x4ff8; // spans page 4 -> page 5
constexpr size_t kMemOff  = 0x5100; // page 5
constexpr size_t kCoreOff = 0x6100; // page 6

constexpr char kImagePath[] =
	"/System/Library/PrivateFrameworks/AppleSystemInfo.framework/Versions/A/AppleSystemInfo";
constexpr uint8_t kCpuFind[] = "\0" "8-Core Intel Xeon W";
constexpr uint8_t kCpuRepl[] = "\0" "AMD Ryzen 7 7730U"; // shorter than kCpuFind
constexpr uint8_t kMemFind[] = "MacBookAir\0MacBookPro10";
constexpr uint8_t kMemRepl[] = "HacBookAir\0HacBookPro10";
constexpr uint8_t kCoreFind[] = {
	0,0,0,0,0,0,0,0, 0x0F,0,0,0, 0x02,0,0,0, 0x1C,0,0,0,0,0,0,0
};
constexpr uint8_t kCoreRepl[] = {
	0,0,0,0,0,0,0,0, 0x0F,0,0,0, 0x02,0,0,0, 0x20
};

struct MockVm {
	std::vector<uint8_t> backing;
	std::vector<uint8_t> task;
	int prot[16] {};
	int maxProt[16] {};
	bool cow[16] {};
	unsigned reads {0}, writes {0}, failWriteAt {0}, corruptWriteAt {0};

	template <typename T>
	void put(size_t off, T v) { memcpy(backing.data() + off, &v, sizeof(v)); }

	MockVm() : backing(kCacheSize), task(kCacheSize) {
		for (int i = 0; i < 16; ++i) {
			prot[i] = SharedCacheCow::kProtRead;
			maxProt[i] = SharedCacheCow::kProtRead | 0x04;
		}
		memcpy(backing.data(), "dyld_v1 x86_64h\0", 16);
		put<uint32_t>(16, 0x200);
		put<uint32_t>(20, 1);
		put<uint32_t>(24, 0x300);
		put<uint32_t>(28, 1);
		put<uint64_t>(224, kBase);
		put<uint64_t>(232, kCacheSize);
		put<uint64_t>(240, 0x10000000);

		put<uint64_t>(0x200, kBase);
		put<uint64_t>(0x208, kCacheSize);
		put<uint64_t>(0x210, 0);
		put<uint32_t>(0x218, 0x05);
		put<uint32_t>(0x21c, 0x01);

		put<uint64_t>(0x300, kBase + kImgOff);
		put<uint32_t>(0x318, 0x400);
		memcpy(backing.data() + 0x400, kImagePath, sizeof(kImagePath));

		put<uint32_t>(kImgOff + 0,  0xFEEDFACFU);
		put<uint32_t>(kImgOff + 4,  0x01000007U);
		put<uint32_t>(kImgOff + 12, 6U);
		put<uint32_t>(kImgOff + 16, 2U);
		put<uint32_t>(kImgOff + 20, 2U * (72 + 80));

		const size_t s0 = kImgOff + 32;
		put<uint32_t>(s0, 0x19U);
		put<uint32_t>(s0 + 4, 72 + 80);
		memcpy(backing.data() + s0 + 8, "__TEXT", 6);
		put<uint64_t>(s0 + 24, kBase + kImgOff);
		put<uint64_t>(s0 + 32, kStrOff + kStrLen - kImgOff);
		put<uint32_t>(s0 + 64, 1);
		memcpy(backing.data() + s0 + 72, "__cstring", 9);
		put<uint64_t>(s0 + 72 + 32, kBase + kStrOff);
		put<uint64_t>(s0 + 72 + 40, kStrLen);

		const size_t s1 = s0 + 72 + 80;
		put<uint32_t>(s1, 0x19U);
		put<uint32_t>(s1 + 4, 72 + 80);
		memcpy(backing.data() + s1 + 8, "__DATA_CONST", 12);
		put<uint64_t>(s1 + 24, kBase + kConstOff);
		put<uint64_t>(s1 + 32, kConstLen);
		put<uint32_t>(s1 + 64, 1);
		memcpy(backing.data() + s1 + 72, "__const", 7);
		put<uint64_t>(s1 + 72 + 32, kBase + kConstOff);
		put<uint64_t>(s1 + 72 + 40, kConstLen);

		memcpy(backing.data() + kNameOff, kCpuFind, sizeof(kCpuFind));
		memcpy(backing.data() + kMemOff,  kMemFind, sizeof(kMemFind));
		memcpy(backing.data() + kCoreOff, kCoreFind, sizeof(kCoreFind));
		task = backing;
	}

	void resetTask() {
		task = backing;
		reads = writes = failWriteAt = corruptWriteAt = 0;
		for (int i = 0; i < 16; ++i) {
			prot[i] = SharedCacheCow::kProtRead;
			maxProt[i] = SharedCacheCow::kProtRead | 0x04;
			cow[i] = false;
		}
	}

	static int read(void *ctx, uint64_t addr, void *dst, size_t len) {
		auto &m = *static_cast<MockVm *>(ctx);
		if (addr < kBase || addr - kBase > kCacheSize || len > kCacheSize - (addr - kBase)) return 1;
		++m.reads;
		memcpy(dst, m.task.data() + (addr - kBase), len);
		return 0;
	}

	static int write(void *ctx, uint64_t addr, const void *src, size_t len) {
		auto &m = *static_cast<MockVm *>(ctx);
		if (addr < kBase || addr - kBase > kCacheSize || len > kCacheSize - (addr - kBase)) return 1;
		++m.writes;
		const bool fail = (m.failWriteAt && m.writes == m.failWriteAt);
		const size_t n = (fail && len > 2) ? 2 : len;
		for (size_t i = 0; i < n; ++i) {
			const size_t off = size_t(addr - kBase + i);
			const size_t pg = off / SharedCacheCow::kPageSize;
			assert(m.prot[pg] & SharedCacheCow::kProtWrite);
			m.task[off] = static_cast<const uint8_t *>(src)[i];
			if (!m.cow[pg]) m.backing[off] = m.task[off];
		}
		if (m.corruptWriteAt && m.writes == m.corruptWriteAt && n)
			m.task[size_t(addr - kBase)] ^= 0x80;
		return fail ? 1 : 0;
	}

	static bool queryProt(void *ctx, uint64_t page, int &p, int &mp) {
		auto &m = *static_cast<MockVm *>(ctx);
		if (page < kBase || page - kBase >= kCacheSize) return false;
		const size_t pg = size_t((page - kBase) / SharedCacheCow::kPageSize);
		p = m.prot[pg];
		mp = m.maxProt[pg];
		return true;
	}

	static int setProt(void *ctx, uint64_t page, bool isMax, int p) {
		auto &m = *static_cast<MockVm *>(ctx);
		if (page < kBase || page - kBase >= kCacheSize) return 1;
		const size_t pg = size_t((page - kBase) / SharedCacheCow::kPageSize);
		if (isMax) m.maxProt[pg] = p;
		else {
			if (p & SharedCacheCow::kProtCopy) {
				m.cow[pg] = true;
				m.maxProt[pg] |= (p & ~SharedCacheCow::kProtCopy);
			}
			m.prot[pg] = p & ~SharedCacheCow::kProtCopy;
		}
		return 0;
	}

	SharedCacheCow::VmOps ops() { return { this, read, write, queryProt, setProt }; }
};

void testDiscoverCommitAndCache() {
	MockVm vm;
	const auto origBacking = vm.backing;
	const SharedCacheCow::Rule rules[] = {
		{ kCpuFind,  sizeof(kCpuFind),  kCpuRepl,  sizeof(kCpuRepl),  false },
		{ kCoreFind, sizeof(kCoreFind), kCoreRepl, sizeof(kCoreRepl), true  },
		{ kMemFind,  sizeof(kMemFind),  kMemRepl,  sizeof(kMemRepl),  false },
	};
	uint8_t scratch[SharedCacheCow::kPageSize + SharedCacheCow::kMaxBytes] {};
	SharedCacheCow::Target targets[3] {};
	size_t targetCnt = 0;
	const char *err = nullptr;
	auto ops = vm.ops();

	assert(SharedCacheCow::discover(ops, kBase, rules, 3, scratch, sizeof(scratch), targets, targetCnt, err));
	assert(targetCnt == 3);
	assert(SharedCacheCow::commitTargets(ops, kBase, targets, targetCnt, err) == SharedCacheCow::Status::Patched);
	assert(memcmp(vm.task.data() + kNameOff, kCpuRepl, sizeof(kCpuRepl)) == 0);
	assert(memcmp(vm.task.data() + kMemOff,  kMemRepl, sizeof(kMemRepl)) == 0);
	assert(memcmp(vm.task.data() + kCoreOff, kCoreRepl, sizeof(kCoreRepl)) == 0);
	assert(vm.backing == origBacking);

	// Re-run on same task: AlreadyPatched, zero writes.
	vm.writes = 0;
	assert(SharedCacheCow::commitTargets(ops, kBase, targets, targetCnt, err) == SharedCacheCow::Status::AlreadyPatched);
	assert(vm.writes == 0);

	// Fresh second task using cached targets only (minimal reads).
	vm.resetTask();
	assert(SharedCacheCow::commitTargets(ops, kBase, targets, targetCnt, err) == SharedCacheCow::Status::Patched);
	assert(vm.reads <= 6);
	assert(vm.backing == origBacking);
	for (int i = 0; i < 16; ++i) {
		assert(vm.prot[i] == SharedCacheCow::kProtRead);
		assert(vm.maxProt[i] == (SharedCacheCow::kProtRead | 0x04));
	}
}

void testRollback() {
	MockVm vm;
	const auto origTask = vm.task;
	const auto origBacking = vm.backing;
	const SharedCacheCow::Rule rules[] = {
		{ kCpuFind, sizeof(kCpuFind), kCpuRepl, sizeof(kCpuRepl), false },
		{ kMemFind, sizeof(kMemFind), kMemRepl, sizeof(kMemRepl), false },
	};
	const SharedCacheCow::Target targets[] = {
		{ kNameOff, &rules[0] },
		{ kMemOff,  &rules[1] },
	};
	const char *err = nullptr;
	auto ops = vm.ops();

	vm.failWriteAt = 2;
	assert(SharedCacheCow::commitTargets(ops, kBase, targets, 2, err) == SharedCacheCow::Status::Error);
	assert(vm.task == origTask);
	assert(vm.backing == origBacking);

	vm.resetTask();
	vm.corruptWriteAt = 1;
	assert(SharedCacheCow::commitTargets(ops, kBase, targets, 2, err) == SharedCacheCow::Status::Error);
	assert(vm.task == origTask);
	assert(vm.backing == origBacking);
}

} // namespace

int main() {
	testDiscoverCommitAndCache();
	testRollback();
	puts("All SharedCacheCow tests passed.");
	return 0;
}
