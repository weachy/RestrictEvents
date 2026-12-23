//
// SharedCacheCow.hpp
// Independent copy-on-write patcher for AppleSystemInfo inside dyld_shared_cache.
// Patches only the current task's private VM pages so compressed cache blocks
// in the unified buffer cache remain unmodified.
//
#ifndef SHARED_CACHE_COW_HPP
#define SHARED_CACHE_COW_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace SharedCacheCow {

static constexpr uint64_t kPageSize   = 4096;
static constexpr uint64_t kUserLimit  = 0x0000800000000000ULL;
static constexpr uint64_t kMaxMeta    = 64ULL * 1024 * 1024;
static constexpr size_t   kMaxBytes   = 64;
static constexpr size_t   kMaxRules   = 3;
static constexpr size_t   kMaxPages   = kMaxRules * 2;
static constexpr int      kProtRead   = 0x01;
static constexpr int      kProtWrite  = 0x02;
static constexpr int      kProtCopy   = 0x10;

struct Rule {
	const uint8_t *find;
	size_t findSize;
	const uint8_t *replace;
	size_t replaceSize;
	bool inConst; // false -> __TEXT.__cstring, true -> __const
};

struct Target {
	uint64_t offset;      // offset relative to cacheBase
	const Rule *rule;
};

struct VmOps {
	void *ctx;
	int  (*read)(void *ctx, uint64_t addr, void *dst, size_t len);
	int  (*write)(void *ctx, uint64_t addr, const void *src, size_t len);
	bool (*queryProt)(void *ctx, uint64_t page, int &prot, int &maxProt);
	int  (*setProt)(void *ctx, uint64_t page, bool setMax, int prot);
};

enum class Status { NoMatch, AlreadyPatched, Patched, Error };

struct Span {
	uint64_t start {0};
	uint64_t len   {0};
	bool covers(uint64_t addr, uint64_t n) const {
		return addr >= start && (addr - start) <= len && n <= len - (addr - start);
	}
};

struct SavedPage {
	uint64_t addr    {0};
	int      prot    {0};
	int      maxProt {0};
	bool     dirty   {false};
};

template <typename T>
inline T readLE(const uint8_t *p) {
	T v {};
	memcpy(&v, p, sizeof(v));
	return v;
}

inline bool vmRead(const VmOps &vm, uint64_t addr, void *dst, size_t len) {
	return addr < kUserLimit && len <= kUserLimit - addr && vm.read(vm.ctx, addr, dst, len) == 0;
}

// Locate AppleSystemInfo image address and slide from the dyld shared cache header.
inline bool locateImage(const VmOps &vm, uint64_t base, uint64_t &imageAddr, uint64_t &slide, Span &cacheSpan) {
	static constexpr char kTargetPath[] =
		"/System/Library/PrivateFrameworks/AppleSystemInfo.framework/Versions/A/AppleSystemInfo";
	if ((base & (kPageSize - 1)) != 0) return false;

	uint8_t hdr[456] {};
	if (!vmRead(vm, base, hdr, sizeof(hdr))) return false;
	if (memcmp(hdr, "dyld_v1 x86_64h", 16) != 0 && memcmp(hdr, "dyld_v1  x86_64", 16) != 0)
		return false;

	const uint32_t mapOff   = readLE<uint32_t>(hdr + 16);
	const uint32_t mapCnt   = readLE<uint32_t>(hdr + 20);
	const uint64_t unslid   = readLE<uint64_t>(hdr + 224);
	const uint64_t cSize    = readLE<uint64_t>(hdr + 232);
	const uint64_t maxSlide = readLE<uint64_t>(hdr + 240);
	if (mapOff < 248 || !mapCnt || mapCnt > 64 || !unslid || unslid > base ||
	    (base - unslid) > maxSlide || !cSize || cSize > kUserLimit - base)
		return false;

	slide = base - unslid;
	cacheSpan = { base, cSize };

	uint8_t map0[32] {};
	if (!cacheSpan.covers(base + mapOff, sizeof(map0)) || !vmRead(vm, base + mapOff, map0, sizeof(map0)))
		return false;
	const uint64_t map0Size = readLE<uint64_t>(map0 + 8);
	if (readLE<uint64_t>(map0) != unslid || readLE<uint64_t>(map0 + 16) != 0 ||
	    !map0Size || map0Size > cSize || !(readLE<uint32_t>(map0 + 28) & kProtRead))
		return false;

	const Span meta { base, map0Size < kMaxMeta ? map0Size : kMaxMeta };
	uint32_t imgOff = readLE<uint32_t>(hdr + 24);
	uint32_t imgCnt = readLE<uint32_t>(hdr + 28);
	if (!imgOff && !imgCnt) {
		imgOff = readLE<uint32_t>(hdr + 448);
		imgCnt = readLE<uint32_t>(hdr + 452);
	}
	if (!imgCnt || imgCnt > 8192 || !meta.covers(base + imgOff, uint64_t(imgCnt) * 32))
		return false;

	uint8_t batch[32 * 16] {};
	char pathBuf[sizeof(kTargetPath)] {};
	imageAddr = 0;
	for (uint32_t i = 0; i < imgCnt; i += 16) {
		const uint32_t n = (imgCnt - i < 16) ? (imgCnt - i) : 16;
		if (!vmRead(vm, base + imgOff + uint64_t(i) * 32, batch, n * 32)) return false;
		for (uint32_t j = 0; j < n; ++j) {
			const uint8_t *e = batch + j * 32;
			const uint64_t pAddr = base + readLE<uint32_t>(e + 24);
			if (!meta.covers(pAddr, sizeof(kTargetPath))) continue;
			if (!vmRead(vm, pAddr, pathBuf, sizeof(pathBuf))) return false;
			if (memcmp(pathBuf, kTargetPath, sizeof(kTargetPath)) != 0) continue;
			const uint64_t raw = readLE<uint64_t>(e);
			if (imageAddr || raw < unslid || raw >= kUserLimit || slide > kUserLimit - raw ||
			    !cacheSpan.covers(raw + slide, 32))
				return false;
			imageAddr = raw + slide;
		}
	}
	return imageAddr != 0;
}

// Parse __TEXT.__cstring and up to 4 __const sections of a Mach-O 64-bit dylib.
inline bool locateSections(const VmOps &vm, uint64_t imageAddr, uint64_t slide,
                           const Span &cacheSpan, Span &cstr, Span (&consts)[4], size_t &constCnt) {
	uint8_t mh[32] {};
	if (!vmRead(vm, imageAddr, mh, sizeof(mh))) return false;
	if (readLE<uint32_t>(mh) != 0xFEEDFACFU || readLE<uint32_t>(mh + 4) != 0x01000007U ||
	    readLE<uint32_t>(mh + 12) != 6U)
		return false;

	const uint32_t ncmds = readLE<uint32_t>(mh + 16);
	const uint32_t cmdsz = readLE<uint32_t>(mh + 20);
	if (!ncmds || ncmds > 128 || cmdsz > 65536 || !cacheSpan.covers(imageAddr + 32, cmdsz))
		return false;

	const Span cmds { imageAddr + 32, cmdsz };
	uint64_t cur = cmds.start;
	cstr = {};
	constCnt = 0;

	for (uint32_t i = 0; i < ncmds; ++i) {
		uint8_t lc[72] {};
		if (!cmds.covers(cur, 8) || !vmRead(vm, cur, lc, 8)) return false;
		const uint32_t size = readLE<uint32_t>(lc + 4);
		if (size < 8 || (size & 7) || !cmds.covers(cur, size)) return false;
		if (readLE<uint32_t>(lc) == 0x19U) {
			if (size < sizeof(lc) || !vmRead(vm, cur, lc, sizeof(lc))) return false;
			const uint32_t nsects = readLE<uint32_t>(lc + 64);
			if (nsects > 64 || size != 72 + nsects * 80) return false;
			const uint64_t segRaw  = readLE<uint64_t>(lc + 24);
			const uint64_t segSize = readLE<uint64_t>(lc + 32);
			if (segRaw >= kUserLimit || slide > kUserLimit - segRaw ||
			    !cacheSpan.covers(segRaw + slide, segSize))
				return false;
			const Span seg { segRaw + slide, segSize };
			const bool isText = memcmp(lc + 8, "__TEXT\0", 7) == 0;
			const bool isData = memcmp(lc + 8, "__DATA_CONST\0", 13) == 0;
			if (!isText && !isData) { cur += size; continue; }
			for (uint32_t j = 0; j < nsects; ++j) {
				uint8_t s[80] {};
				if (!vmRead(vm, cur + 72 + j * 80, s, sizeof(s))) return false;
				const uint64_t sRaw  = readLE<uint64_t>(s + 32);
				const uint64_t sSize = readLE<uint64_t>(s + 40);
				if (!sSize || sSize > 1024 * 1024 || sRaw >= kUserLimit ||
				    slide > kUserLimit - sRaw || !seg.covers(sRaw + slide, sSize))
					continue;
				if (isText && memcmp(s, "__cstring\0", 10) == 0 && !cstr.len)
					cstr = { sRaw + slide, sSize };
				else if (memcmp(s, "__const\0", 8) == 0 && constCnt < 4)
					consts[constCnt++] = { sRaw + slide, sSize };
			}
		}
		cur += size;
	}
	return cstr.len != 0;
}

// Find a unique occurrence of [pat, pat+patLen) within [span.start, span.start+span.len).
inline bool scanUnique(const VmOps &vm, const Span &span, const uint8_t *pat, size_t patLen,
                       uint8_t *scratch, size_t scratchCap, uint64_t &outAddr) {
	if (!pat || !patLen || patLen > kMaxBytes || scratchCap < kPageSize + patLen) return false;
	uint64_t hit = 0;
	for (uint64_t off = 0; off < span.len; off += kPageSize) {
		const uint64_t rem = span.len - off;
		const size_t chunk = (rem < kPageSize + patLen - 1) ? size_t(rem) : (kPageSize + patLen - 1);
		if (!vmRead(vm, span.start + off, scratch, chunk)) return false;
		for (size_t i = 0; i < kPageSize && i + patLen <= chunk; ++i) {
			if (memcmp(scratch + i, pat, patLen) == 0) {
				if (hit != 0) return false; // ambiguous
				hit = span.start + off + i;
			}
		}
	}
	outAddr = hit;
	return true;
}

inline bool restoreProts(const VmOps &vm, SavedPage *pages, size_t pageCnt) {
	bool ok = true;
	for (size_t i = 0; i < pageCnt; ++i) {
		if (!pages[i].dirty) continue;
		if (vm.setProt(vm.ctx, pages[i].addr, false, pages[i].prot) == 0 &&
		    vm.setProt(vm.ctx, pages[i].addr, true,  pages[i].maxProt) == 0)
			pages[i].dirty = false;
		else
			ok = false;
	}
	return ok;
}

// Apply rules at known cache offsets using private VM_PROT_COPY pages with full rollback.
inline Status commitTargets(const VmOps &vm, uint64_t base, const Target *targets, size_t targetCnt,
                            const char *&err) {
	uint8_t orig[kMaxRules][kMaxBytes] {};
	const Target *pending[kMaxRules] {};
	size_t pendingCnt = 0;
	uint8_t verifyBuf[kMaxBytes] {};

	for (size_t i = 0; i < targetCnt; ++i) {
		const Rule *r = targets[i].rule;
		if (!r || !r->find || !r->replace || !r->findSize || !r->replaceSize ||
		    r->findSize > kMaxBytes || r->replaceSize > kMaxBytes ||
		    targets[i].offset > kUserLimit - base)
			return Status::NoMatch;
		const uint64_t addr = base + targets[i].offset;
		if (!vmRead(vm, addr, verifyBuf, r->findSize)) {
			err = "target read";
			return Status::NoMatch;
		}
		if (memcmp(verifyBuf, r->replace, r->replaceSize) == 0)
			continue;
		if (memcmp(verifyBuf, r->find, r->findSize) != 0) {
			err = "target signature mismatch";
			return Status::NoMatch;
		}
		memcpy(orig[pendingCnt], verifyBuf, r->replaceSize);
		pending[pendingCnt++] = &targets[i];
	}
	if (!pendingCnt) return Status::AlreadyPatched;

	// Collect unique 4 KB pages covered by pending writes.
	SavedPage pages[kMaxPages] {};
	size_t pageCnt = 0;
	for (size_t i = 0; i < pendingCnt; ++i) {
		const uint64_t start = base + pending[i]->offset;
		const uint64_t firstPage = start & ~(kPageSize - 1);
		const uint64_t lastPage  = (start + pending[i]->rule->replaceSize - 1) & ~(kPageSize - 1);
		for (uint64_t p = firstPage; p <= lastPage; p += kPageSize) {
			bool seen = false;
			for (size_t j = 0; j < pageCnt; ++j)
				if (pages[j].addr == p) { seen = true; break; }
			if (seen) continue;
			if (pageCnt == kMaxPages) { err = "page limit"; return Status::Error; }
			int prot = 0, maxProt = 0;
			if (!vm.queryProt(vm.ctx, p, prot, maxProt) || !(prot & kProtRead) || (prot & kProtWrite)) {
				err = "query prot";
				return Status::Error;
			}
			pages[pageCnt++] = { p, prot, maxProt, false };
		}
	}

	// Switch each target page to a private copy-on-write RW mapping (dropping X avoids W+X).
	for (size_t i = 0; i < pageCnt; ++i) {
		pages[i].dirty = true;
		if (vm.setProt(vm.ctx, pages[i].addr, false, kProtRead | kProtWrite | kProtCopy) != 0) {
			err = restoreProts(vm, pages, pageCnt) ? "cow protect" : "restore prot";
			return Status::Error;
		}
	}

	size_t written = 0;
	bool ok = true;
	for (size_t i = 0; i < pendingCnt; ++i) {
		const uint64_t addr = base + pending[i]->offset;
		const Rule *r = pending[i]->rule;
		written = i + 1;
		if (vm.write(vm.ctx, addr, r->replace, r->replaceSize) != 0 ||
		    !vmRead(vm, addr, verifyBuf, r->replaceSize) ||
		    memcmp(verifyBuf, r->replace, r->replaceSize) != 0) {
			err = "write/verify";
			ok = false;
			break;
		}
	}
	if (ok) {
		if (restoreProts(vm, pages, pageCnt)) return Status::Patched;
		err = "restore prot";
		return Status::Error;
	}

	// Roll back any attempted writes and restore original protections.
	for (size_t i = 0; i < written; ++i)
		vm.write(vm.ctx, base + pending[i]->offset, orig[i], pending[i]->rule->replaceSize);
	if (!restoreProts(vm, pages, pageCnt)) err = "restore prot after rollback";
	return Status::Error;
}

// Discover rule offsets inside AppleSystemInfo and record them in outTargets.
inline bool discover(const VmOps &vm, uint64_t base, const Rule *rules, size_t ruleCnt,
                     uint8_t *scratch, size_t scratchCap, Target *outTargets, size_t &outCnt,
                     const char *&err) {
	outCnt = 0;
	if (!rules || !ruleCnt || ruleCnt > kMaxRules) return false;
	uint64_t img = 0, slide = 0;
	Span cacheSpan {};
	if (!locateImage(vm, base, img, slide, cacheSpan)) {
		err = "locate AppleSystemInfo";
		return false;
	}
	Span cstr {}, consts[4] {};
	size_t constCnt = 0;
	if (!locateSections(vm, img, slide, cacheSpan, cstr, consts, constCnt)) {
		err = "parse sections";
		return false;
	}
	for (size_t i = 0; i < ruleCnt; ++i) {
		const Rule &r = rules[i];
		if (!r.find || !r.replace || !r.findSize || !r.replaceSize) continue;
		uint64_t hit = 0;
		bool found = false;
		if (!r.inConst) {
			found = scanUnique(vm, cstr, r.find, r.findSize, scratch, scratchCap, hit) && hit != 0;
			if (!found)
				found = scanUnique(vm, cstr, r.replace, r.replaceSize, scratch, scratchCap, hit) && hit != 0;
		} else {
			for (size_t c = 0; c < constCnt && !found; ++c)
				found = scanUnique(vm, consts[c], r.find, r.findSize, scratch, scratchCap, hit) && hit != 0;
			for (size_t c = 0; c < constCnt && !found; ++c)
				found = scanUnique(vm, consts[c], r.replace, r.replaceSize, scratch, scratchCap, hit) && hit != 0;
		}
		if (!found || hit < base) {
			err = "rule not found";
			return false;
		}
		outTargets[outCnt++] = { hit - base, &rules[i] };
	}
	return outCnt > 0;
}

} // namespace SharedCacheCow

#endif // SHARED_CACHE_COW_HPP
