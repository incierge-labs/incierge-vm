// SPDX-License-Identifier: Apache-2.0
//! The VM: a guest physical address space.
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::mem;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};

use ivm_devices::tap;
use ivm_proto::{BranchIdentity, Epoch};
use serde::{Deserialize, Serialize};

use crate::backend::HypervisorBackend;
use crate::error::{Error, Result};
use crate::history::{BLOCK, Block, DirtyLog, Moment, Pages};
use crate::hvf::Hvf;
use crate::memory::{HostPages, PAGE_SIZE};
use crate::sys;

/// What the guest may do with a RAM region. The host can always access it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perms(pub(crate) u64);

impl Perms {
    const NONE: Self = Self(0);
    pub const R: Self = Self(sys::HV_MEMORY_READ);
    pub const RW: Self = Self(sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE);
    pub const RX: Self = Self(sys::HV_MEMORY_READ | sys::HV_MEMORY_EXEC);
    pub const RWX: Self = Self(sys::HV_MEMORY_READ | sys::HV_MEMORY_WRITE | sys::HV_MEMORY_EXEC);

    /// Bit 0 is to read, bit 1 to write, and bit 2 to execute.
    pub const fn bits(self) -> u64 {
        self.0
    }

    fn writable(self) -> bool {
        self.0 & sys::HV_MEMORY_WRITE != 0
    }

    fn without_write(self) -> Self {
        Self(self.0 & !sys::HV_MEMORY_WRITE)
    }
}

struct Region {
    base: u64,
    perms: Perms,
    /// It is a part of a kernel, and not of what the host has set up around that.
    is_image: bool,
    pages: HostPages,
}

impl Region {
    /// Offset of `ipa`, if the `len` bytes there are all in this region.
    fn offset(&self, ipa: u64, len: usize) -> Option<usize> {
        let offset = usize::try_from(ipa.checked_sub(self.base)?).ok()?;
        (offset.checked_add(len)? <= self.pages.len()).then_some(offset)
    }

    /// Give the guest access.
    fn map(&self, hv: &impl HypervisorBackend, perms: Perms) -> Result<()> {
        // SAFETY: `pages` is a page-aligned mapping of this size. `Ram` and
        // `Vm` keep it until it is unmapped or the VM is destroyed.
        unsafe { hv.map(self.pages.as_ptr(), self.base, self.pages.len(), perms) }
    }

    /// Undo `map`.
    fn unmap(&self, hv: &impl HypervisorBackend) -> Result<()> {
        hv.unmap(self.base, self.pages.len())
    }
}

/// A region of RAM without its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegionDescriptor {
    pub base: u64,
    pub len: u64,
    pub perms: u64,
    /// See [`Region::is_image`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_image: bool,
}

impl RegionDescriptor {
    /// Whether [`Vm::map_ram`] would accept this besides `others`.
    pub fn is_valid(&self, others: &[Self]) -> bool {
        let page = PAGE_SIZE as u64;
        let known = [Perms::R, Perms::RW, Perms::RX, Perms::RWX];
        let Some(end) = self.base.checked_add(self.len) else {
            return false;
        };
        self.len > 0
            && self.base.is_multiple_of(page)
            && self.len.is_multiple_of(page)
            && known.contains(&Perms(self.perms))
            && !(self.base < tap::BASE + tap::SIZE && tap::BASE < end)
            && others
                .iter()
                .all(|o| end <= o.base || o.base + o.len <= self.base)
    }
}

/// Changed pages are copied back one by one. But if so many or more of a block were
/// changed, the kernel replaces all of it by a copy-on-write copy, which costs about as
/// much as copying ten. Blocks are aligned, so RAM does not consist of ever more pieces.
/// Such a copy has all layers of the original below it, so pages are copied one by one all
/// the same if there would be too many of them.
const REPLACE_FROM: u32 = BLOCK as u32 / 2;

/// How many generations of a machine may share their RAM. The next one gets a copy of
/// its own, so there are never more layers than this to look through for a page.
pub const CHAIN_LIMIT: u32 = 64;

/// How the RAM of a machine is spread over the layers of its history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Layout {
    pub regions: usize,
    pub pages: usize,
    /// Runs of neighbouring pages that are in the same layer.
    pub extents: usize,
    /// How many layers the kernel has to go down for the page that is lowest.
    pub deepest: u32,
}

impl Layout {
    /// How many of all neighbouring pages are in different layers: 0 if each region is in
    /// one piece, and 1 if no two pages next to each other are together.
    pub fn fragmentation(&self) -> f64 {
        let neighbours = self.pages.saturating_sub(self.regions);
        self.extents.saturating_sub(self.regions) as f64 / neighbours.max(1) as f64
    }
}

/// The RAM of one machine: that of the [`Vm`], or that of a machine which is
/// not on the hardware at the moment.
pub(crate) struct Ram {
    regions: Vec<Region>,
    /// What was changed since the last checkpoint, if there was one.
    log: RefCell<Option<DirtyLog>>,
    /// How many copies were made one of the other to get here, at most. Taking a copy
    /// changes this, but nothing else.
    depth: AtomicU32,
    /// `None` if layers are never merged.
    chain_limit: Option<u32>,
}

impl Default for Ram {
    fn default() -> Self {
        Self::of(Vec::new())
    }
}

impl Ram {
    fn of(regions: Vec<Region>) -> Self {
        Self {
            regions,
            log: RefCell::default(),
            depth: AtomicU32::new(0),
            chain_limit: Some(CHAIN_LIMIT),
        }
    }

    /// RAM made of the regions that `pages` returns, given their number and size.
    pub fn assemble(
        regions: &[RegionDescriptor],
        pages: impl Fn(usize, usize) -> Result<HostPages>,
    ) -> Result<Self> {
        let region = |(n, r): (usize, &RegionDescriptor)| {
            Ok(Region {
                base: r.base,
                perms: Perms(r.perms),
                is_image: r.is_image,
                pages: pages(n, r.len as usize)?,
            })
        };
        let regions = regions
            .iter()
            .enumerate()
            .map(region)
            .collect::<Result<_>>()?;
        Ok(Self::of(regions))
    }

    pub fn describe(&self) -> Vec<RegionDescriptor> {
        let describe = |r: &Region| RegionDescriptor {
            base: r.base,
            len: r.pages.len() as u64,
            perms: r.perms.0,
            is_image: r.is_image,
        };
        self.regions.iter().map(describe).collect()
    }

    pub fn pages(&self) -> impl Iterator<Item = &HostPages> {
        self.regions.iter().map(|r| &r.pages)
    }

    /// Whether there is no RAM at all.
    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// A copy outside the VM. At the chain limit it gets independent pages.
    /// Otherwise it adds a copy-on-write layer. A caller that may still write
    /// to the source records its own new layer with [`Self::add_layer`].
    pub fn snapshot(&self) -> Result<Self> {
        // A frozen source cannot merge in place. Give its copy independent pages.
        if self.is_deep() {
            return self.flatten();
        }
        let copy = |r: &Region| {
            Ok(Region {
                base: r.base,
                perms: r.perms,
                is_image: r.is_image,
                pages: r.pages.snapshot()?,
            })
        };
        let regions = self.regions.iter().map(copy).collect::<Result<_>>()?;
        Ok(Self {
            depth: AtomicU32::new(self.depth() + 1),
            chain_limit: self.chain_limit,
            ..Self::of(regions)
        })
    }

    /// A copy that shares nothing with any other.
    pub fn flatten(&self) -> Result<Self> {
        let copy = |r: &Region| {
            Ok(Region {
                base: r.base,
                perms: r.perms,
                is_image: r.is_image,
                pages: r.pages.flatten()?,
            })
        };
        let regions = self.regions.iter().map(copy).collect::<Result<_>>()?;
        Ok(Self {
            chain_limit: self.chain_limit,
            ..Self::of(regions)
        })
    }

    /// Have this share nothing with any other. It must not be mapped.
    pub fn merge_layers(&mut self) -> Result<()> {
        let flat = self.flatten()?;
        *self = Self {
            log: mem::take(&mut self.log),
            ..flat
        };
        Ok(())
    }

    pub fn depth(&self) -> u32 {
        self.depth.load(Ordering::Relaxed)
    }

    /// The next store to any page goes to a new layer.
    pub fn add_layer(&self) {
        if !self.is_deep() {
            self.depth.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_chain_limit(&mut self, limit: Option<u32>) {
        self.chain_limit = limit;
    }

    /// Whether it is time to [`flatten`](Self::flatten) this.
    pub fn is_deep(&self) -> bool {
        self.chain_limit.is_some_and(|limit| self.depth() >= limit)
    }

    pub fn read(&self, ipa: u64, buf: &mut [u8]) -> Result<()> {
        let (pages, offset) = self.locate(ipa, buf.len())?;
        pages.read(offset, buf);
        Ok(())
    }

    pub fn write(&mut self, ipa: u64, data: &[u8]) -> Result<()> {
        let (region, offset) = self.find(ipa, data.len())?;
        self.regions[region].pages.write(offset, data);
        if let Some(log) = self.log.get_mut()
            && !data.is_empty()
        {
            for page in offset / PAGE_SIZE..=(offset + data.len() - 1) / PAGE_SIZE {
                log.mark(region, page);
            }
        }
        Ok(())
    }

    /// See [`Layout`]. This asks the kernel about each page.
    pub fn layout(&self) -> Result<Layout> {
        let mut layout = Layout::default();
        for region in &self.regions {
            let origins = region.pages.origins()?;
            let breaks = origins.windows(2).filter(|w| w[0].0 != w[1].0).count();
            let deepest = origins.iter().map(|(_, depth)| *depth).max();
            layout.regions += 1;
            layout.pages += origins.len();
            layout.extents += 1 + breaks;
            layout.deepest = layout.deepest.max(deepest.unwrap_or(0));
        }
        Ok(layout)
    }

    /// How many pages the machine has in the RAM of the host, exactly.
    pub fn resident_pages(&self) -> Result<usize> {
        let count = |r: &Region| Ok(r.pages.count_pages()?.resident);
        self.regions.iter().map(count).sum()
    }

    /// The same, but quickly, and possibly too high.
    pub fn estimate_resident(&self) -> Result<usize> {
        let count = |r: &Region| {
            let pages = r.pages.estimate_resident()?;
            Ok(pages.min(r.pages.len() / PAGE_SIZE))
        };
        self.regions.iter().map(count).sum()
    }

    /// The guest physical addresses of all regions.
    pub fn ranges(&self) -> Vec<Range<u64>> {
        let range = |r: &Region| r.base..r.base + r.pages.len() as u64;
        self.regions.iter().map(range).collect()
    }

    /// Whether the guest may write to all of the `len` bytes at `ipa`.
    fn is_guest_writable(&self, ipa: u64, len: usize) -> bool {
        self.regions
            .iter()
            .any(|r| r.offset(ipa, len).is_some() && r.perms.writable())
    }

    /// Whether the page at `base` is a region of its own that the host has mapped with
    /// `perms`, as it does for a device.
    fn is_device_page(&self, base: u64, perms: Perms) -> bool {
        self.regions.iter().any(|r| {
            r.base == base && r.pages.len() == PAGE_SIZE && r.perms == perms && !r.is_image
        })
    }

    fn locate(&self, ipa: u64, len: usize) -> Result<(&HostPages, usize)> {
        let (region, offset) = self.find(ipa, len)?;
        Ok((&self.regions[region].pages, offset))
    }

    /// Index of the region with the `len` bytes at `ipa`, and their offset in it.
    fn find(&self, ipa: u64, len: usize) -> Result<(usize, usize)> {
        let mut regions = self.regions.iter().enumerate();
        regions
            .find_map(|(n, r)| Some((n, r.offset(ipa, len)?)))
            .ok_or(Error::OutOfBounds { ipa, len })
    }

    /// What the guest may do with a region as a whole.
    fn mapped_perms(&self, region: &Region) -> Perms {
        match *self.log.borrow() {
            Some(_) => region.perms.without_write(),
            None => region.perms,
        }
    }

    /// The first `count` regions are mapped anew, so the guest traps on its next store
    /// to every page there.
    fn forget_open_pages(&mut self, count: usize) {
        if let Some(log) = self.log.get_mut() {
            log.close_regions(count);
        }
    }

    /// Map all regions into the VM, or none. If the guest keeps access to one all the same,
    /// that is noted in `condemned`, and this has no RAM any more.
    fn map(&mut self, hv: &impl HypervisorBackend, condemned: &Cell<bool>) -> Result<()> {
        self.forget_open_pages(self.regions.len());
        for (index, region) in self.regions.iter().enumerate() {
            if let Err(error) = region.map(hv, self.mapped_perms(region)) {
                // Each of them, whatever happens to the others, and once more if it fails.
                let is_stuck = |r: &&Region| r.unmap(hv).or_else(|_| r.unmap(hv)).is_err();
                if self.regions[..index].iter().filter(is_stuck).count() > 0 {
                    condemned.set(true);
                    self.leak();
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Restore the entire unmapped prefix on failure or retire the VM.
    fn unmap(&mut self, hv: &impl HypervisorBackend, condemned: &Cell<bool>) -> Result<()> {
        for index in 0..self.regions.len() {
            if let Err(error) = self.regions[index].unmap(hv) {
                self.forget_open_pages(index);
                for region in &self.regions[..index] {
                    if region.map(hv, self.mapped_perms(region)).is_err() {
                        condemned.set(true);
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// This moment, and how it relates to earlier ones if that was noted.
    pub fn now(&self) -> Moment {
        self.log
            .borrow()
            .as_ref()
            .map_or_else(Moment::new, DirtyLog::now)
    }

    /// Note changes from `now` on. A failed first installation has no log to
    /// handle write faults, so every protection already changed must be undone.
    fn start_log(
        &mut self,
        hv: &impl HypervisorBackend,
        now: Moment,
        condemned: &Cell<bool>,
    ) -> Result<()> {
        if self.log.get_mut().is_some() {
            self.close_pages(hv)?;
        } else {
            for (index, region) in self.regions.iter().enumerate() {
                if !region.perms.writable() {
                    continue;
                }
                let closed = region.perms.without_write();
                if let Err(error) = hv.protect(region.base, region.pages.len(), closed) {
                    for prior in self.regions[..index].iter().filter(|r| r.perms.writable()) {
                        if hv
                            .protect(prior.base, prior.pages.len(), prior.perms)
                            .is_err()
                        {
                            condemned.set(true);
                        }
                    }
                    return Err(error);
                }
            }
        }
        self.begin_log(now);
        Ok(())
    }

    /// Note the pages that are changed from `now` on. None of this is mapped, or the
    /// guest cannot write to any of it.
    pub fn begin_log(&self, now: Moment) {
        self.log.replace(Some(DirtyLog::new(now)));
    }

    /// Note nothing any more. If this fails and there is a log, that still has all changes.
    fn stop_log(&mut self, hv: &impl HypervisorBackend) -> Result<()> {
        for (index, region) in self.regions.iter().enumerate() {
            if !region.perms.writable() {
                continue;
            }
            if let Err(error) = hv.protect(region.base, region.pages.len(), region.perms) {
                self.close_regions(hv, index + 1);
                return Err(error);
            }
        }
        self.log.take();
        Ok(())
    }

    /// Make the guest trap on the next store to every page of the first `count` regions,
    /// which it may have access to as a whole.
    fn close_regions(&mut self, hv: &impl HypervisorBackend, count: usize) {
        let Some(log) = self.log.get_mut() else {
            return;
        };
        for (index, region) in self.regions[..count].iter().enumerate() {
            if !region.perms.writable() {
                continue;
            }
            let (len, closed) = (region.pages.len(), region.perms.without_write());
            let pages = 0..len / PAGE_SIZE;
            if hv.protect(region.base, len, closed).is_ok() {
                log.close_blocks(index, &pages);
            } else {
                // Nobody would notice a store to any of them, so all count as changed.
                pages.for_each(|page| log.open(index, page));
            }
        }
    }

    /// Make the guest trap on the next store to every page. The pages stay dirty.
    fn close_pages(&mut self, hv: &impl HypervisorBackend) -> Result<()> {
        let Some(log) = self.log.get_mut() else {
            return Ok(());
        };
        log.close(|region, first, count| {
            let Region { base, perms, .. } = self.regions[region];
            let start = base + (first * PAGE_SIZE) as u64;
            hv.protect(start, count * PAGE_SIZE, perms.without_write())
        })
    }

    /// The guest was not permitted to access `ipa`. If that is because its stores
    /// there are to be noted, do so, and return true: it can try again.
    fn open_page(&mut self, hv: &impl HypervisorBackend, ipa: u64) -> Result<bool> {
        let Ok((region, offset)) = self.find(ipa, 1) else {
            return Ok(false);
        };
        let Region { base, perms, .. } = self.regions[region];
        let page = offset / PAGE_SIZE;
        match self.log.get_mut() {
            // Should the access be a fetch that the region does not permit, it fails
            // again, and the page is open by then.
            Some(log) if perms.writable() && !log.is_open(region, page) => {
                hv.protect(base + (page * PAGE_SIZE) as u64, PAGE_SIZE, perms)?;
                log.open(region, page);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Get `pages` back from `earlier`, and make the guest trap on its next store to every
    /// page. If this fails, all contents are as before. From then on, this is at least as deep
    /// as a [copy](Self::snapshot) of `earlier`, if it shares any page with that.
    fn take_back(
        &mut self,
        hv: &impl HypervisorBackend,
        earlier: &Self,
        pages: &Pages,
        condemned: &Cell<bool>,
    ) -> Result<()> {
        let depth = earlier.depth() + 1;
        let may_share = self.chain_limit.is_none_or(|limit| depth <= limit);
        let (runs, single) = self.plan(pages, may_share);
        // What was replaced, to undo that.
        let mut replaced = Vec::with_capacity(runs.len());
        let result = runs.into_iter().try_for_each(|run| {
            // SAFETY: take_back has exclusive RAM access with the guest stopped.
            // The alias stays in this call and is dropped after commit or rollback.
            let old = unsafe { self.regions[run.region].pages.keep(run.bytes()) }?;
            let source = &earlier.regions[run.region].pages;
            let mut is_mapped = true;
            let result = self.replace(hv, &run, source, run.bytes().start, &mut is_mapped);
            // If it could not even be unmapped, nothing has happened to it.
            if result.is_ok() || !is_mapped {
                replaced.push(Replaced {
                    run,
                    old,
                    is_mapped,
                });
            }
            result
        });
        let result = result
            .and_then(|()| self.close_pages(hv))
            .and_then(|()| self.forget_translations(hv, condemned));
        if result.is_err() {
            self.put_back(hv, replaced, condemned);
            return result;
        }
        if !replaced.is_empty() {
            let own = self.depth.get_mut();
            *own = depth.max(*own);
        }
        for ((region, block), bits) in single {
            let source = &earlier.regions[region].pages;
            for page in (0..BLOCK).filter(|page| bits & 1 << page != 0) {
                let offset = (block * BLOCK + page) * PAGE_SIZE;
                self.regions[region].pages.copy_page(source, offset);
            }
        }
        Ok(())
    }

    /// Make the hardware forget the guest's own address translations. They may be from page
    /// tables that it has selected without any store. Taking any page away does that, see
    /// [`HypervisorBackend::protect`].
    fn forget_translations(
        &self,
        hv: &impl HypervisorBackend,
        condemned: &Cell<bool>,
    ) -> Result<()> {
        let Some(region) = self.regions.first() else {
            return Ok(());
        };
        hv.protect(region.base, PAGE_SIZE, Perms::NONE)?;
        let give_back = || hv.protect(region.base, PAGE_SIZE, self.mapped_perms(region));
        give_back().inspect_err(|_| {
            if give_back().is_err() {
                condemned.set(true);
            }
        })
    }

    /// Divide `pages` into runs of blocks to be replaced, and blocks with pages to be
    /// copied one by one. Without `may_share`, that is all of them.
    fn plan(&self, pages: &Pages, may_share: bool) -> (Vec<Run>, Vec<(Block, u64)>) {
        let mut runs: Vec<Run> = Vec::new();
        let mut single = Vec::new();
        for (&(region, block), &bits) in pages {
            if !may_share || bits.count_ones() < REPLACE_FROM {
                single.push(((region, block), bits));
                continue;
            }
            let start = block * BLOCK;
            let end = (start + BLOCK).min(self.regions[region].pages.len() / PAGE_SIZE);
            match runs.last_mut() {
                Some(run) if run.region == region && run.pages.end == start => {
                    run.pages.end = end;
                }
                _ => runs.push(Run {
                    region,
                    pages: start..end,
                }),
            }
        }
        (runs, single)
    }

    /// Replace a run by a copy-on-write copy of what is at `offset` in `source`. If this
    /// fails, the guest may have no access to it. `is_mapped` says whether it has, before
    /// and after this.
    fn replace(
        &mut self,
        hv: &impl HypervisorBackend,
        run: &Run,
        source: &HostPages,
        offset: usize,
        is_mapped: &mut bool,
    ) -> Result<()> {
        let bytes = run.bytes();
        let perms = self.mapped_perms(&self.regions[run.region]);
        let Region { base, pages, .. } = &mut self.regions[run.region];
        let ipa = *base + bytes.start as u64;
        if *is_mapped {
            hv.unmap(ipa, bytes.len())?;
            *is_mapped = false;
        }
        // From here on it is only mapped without write access.
        if let Some(log) = self.log.get_mut() {
            log.close_blocks(run.region, &run.pages);
        }
        pages.replace(bytes.clone(), source, offset)?;
        // SAFETY: this is a part of a region, for which the same holds as in
        // `Region::map`.
        unsafe { hv.map(pages.at(bytes.start), ipa, bytes.len(), perms) }?;
        *is_mapped = true;
        Ok(())
    }

    /// Undo [`Self::replace`]. Retire the VM if a run stays unmapped.
    fn put_back(
        &mut self,
        hv: &impl HypervisorBackend,
        replaced: Vec<Replaced>,
        condemned: &Cell<bool>,
    ) {
        for replaced in replaced {
            let Replaced {
                run,
                old,
                mut is_mapped,
            } = replaced;
            if self.replace(hv, &run, &old, 0, &mut is_mapped).is_ok() {
                continue;
            }
            // Memory that the guest has access to has to stay where it is, but its contents
            // can be copied back.
            let bytes = run.bytes();
            let region = &mut self.regions[run.region];
            let mut page = vec![0; PAGE_SIZE];
            for offset in (0..bytes.len()).step_by(PAGE_SIZE) {
                old.read(offset, &mut page);
                region.pages.write(bytes.start + offset, &page);
            }
            if !is_mapped {
                let region = &self.regions[run.region];
                let ipa = region.base + bytes.start as u64;
                let perms = self.mapped_perms(region);
                // SAFETY: as in `replace`.
                if unsafe { hv.map(region.pages.at(bytes.start), ipa, bytes.len(), perms) }.is_err()
                {
                    condemned.set(true);
                }
            }
        }
    }

    /// Keep memory that the guest may still have access to allocated forever.
    fn leak(&mut self) {
        mem::forget(mem::take(&mut self.regions));
    }
}

/// Pages of a region that follow each other.
struct Run {
    region: usize,
    pages: Range<usize>,
}

impl Run {
    fn bytes(&self) -> Range<usize> {
        self.pages.start * PAGE_SIZE..self.pages.end * PAGE_SIZE
    }
}

/// A run that was replaced, or at least taken away from the guest.
struct Replaced {
    run: Run,
    /// What was there before.
    old: HostPages,
    /// Whether the guest has access to what is there now.
    is_mapped: bool,
}

/// Bytes that devices have moved from and to the RAM of the guest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Transferred {
    pub from_guest: u64,
    pub to_guest: u64,
}

impl Transferred {
    pub(crate) fn add_to(self, usage: &mut crate::Usage) {
        usage.io_out_bytes = usage.io_out_bytes.saturating_add(self.from_guest);
        usage.io_in_bytes = usage.io_in_bytes.saturating_add(self.to_guest);
    }
}

/// A VM of the hypervisor `B`, destroyed on drop. macOS gives a process one. It stays
/// on its thread:
///
/// ```compile_fail
/// fn is_send<T: Send>() {}
/// is_send::<ivm_vmm::Vm>();
/// ```
pub struct Vm<B: HypervisorBackend = Hvf> {
    hv: B,
    /// Mapped into the VM.
    ram: RefCell<Ram>,
    transferred: Cell<Transferred>,
    /// Execution and epoch at the most recent device dispatch.
    caller: RefCell<Option<(BranchIdentity, Epoch)>>,
    /// The guest may have access to RAM, or have registers, of another machine.
    condemned: Cell<bool>,
    /// A vCPU belongs to the thread that made it, and so does this.
    not_send: PhantomData<*const ()>,
}

impl Vm {
    /// A VM on the hypervisor of this host. Fails with
    /// [`HvStatus::BUSY`](crate::HvStatus::BUSY) while the process has another.
    pub fn new() -> Result<Self> {
        Self::on_backend()
    }
}

impl<B: HypervisorBackend> Vm<B> {
    /// Like [`Vm::new`], on another backend.
    pub fn on_backend() -> Result<Self> {
        Ok(Self {
            hv: B::create_vm()?,
            ram: RefCell::default(),
            transferred: Cell::default(),
            caller: RefCell::default(),
            condemned: Cell::new(false),
            not_send: PhantomData,
        })
    }

    pub(crate) fn backend(&self) -> &B {
        &self.hv
    }

    /// Never run a guest here again. The hardware may still hold mappings,
    /// so retain their backing until destruction and deny access from the host.
    pub(crate) fn condemn(&self) {
        self.condemned.set(true);
    }

    /// Fails if it is not known any more which machine this is.
    pub(crate) fn check_sound(&self) -> Result<()> {
        if self.condemned.get() {
            return Err(Error::Condemned);
        }
        Ok(())
    }

    /// Publish the execution and epoch together before calling a device.
    pub(crate) fn note_caller(&self, identity: &BranchIdentity, epoch: Epoch) {
        let mut caller = self.caller.borrow_mut();
        if caller
            .as_ref()
            .is_none_or(|(id, e)| id != identity || *e != epoch)
        {
            *caller = Some((identity.clone(), epoch));
        }
    }

    pub(crate) fn caller_is(&self, assigned: &BranchIdentity, epoch: Epoch) -> bool {
        self.caller
            .borrow()
            .as_ref()
            .is_some_and(|(caller, current)| {
                *current == epoch
                    && caller.vm() == assigned.vm()
                    && caller.execution() == assigned.execution()
            })
    }

    pub(crate) fn caller_has_rights_of(&self, assigned: &BranchIdentity, epoch: Epoch) -> bool {
        self.caller_is(assigned, epoch)
            && self.caller.borrow().as_ref().is_some_and(|(caller, _)| {
                (caller.may_commit() || !assigned.may_commit())
                    && (caller.may_act_irreversibly() || !assigned.may_act_irreversibly())
            })
    }

    pub(crate) fn caller_may_act_irreversibly(&self) -> bool {
        self.caller
            .borrow()
            .as_ref()
            .is_some_and(|(id, _)| id.may_act_irreversibly())
    }

    /// Map `size` bytes of new, zeroed RAM at guest physical address `base`.
    /// Both must be multiples of [`PAGE_SIZE`]. The window of the tap device is
    /// off limits: accesses to RAM there would not trap, and so bypass it.
    pub fn map_ram(&mut self, base: u64, size: usize, perms: Perms) -> Result<()> {
        self.map_region(base, size, perms, false)
    }

    /// The same for a segment of a kernel. Wherever that is, it is never taken for the page
    /// of a device.
    pub(crate) fn map_image(&mut self, base: u64, size: usize, perms: Perms) -> Result<()> {
        self.map_region(base, size, perms, true)
    }

    fn map_region(&mut self, base: u64, size: usize, perms: Perms, is_image: bool) -> Result<()> {
        self.check_sound()?;
        let ram = self.ram.get_mut();
        let regions = &mut ram.regions;
        let invalid = |reason| Error::InvalidRegion { base, size, reason };
        if size == 0 {
            return Err(invalid("it is empty"));
        }
        if !base.is_multiple_of(PAGE_SIZE as u64) || !size.is_multiple_of(PAGE_SIZE) {
            return Err(invalid("it is not aligned to 16 KiB pages"));
        }
        let end = base
            .checked_add(size as u64)
            .ok_or_else(|| invalid("it exceeds the address space"))?;
        if regions
            .iter()
            .any(|r| base < r.base + r.pages.len() as u64 && r.base < end)
        {
            return Err(invalid("it overlaps another region"));
        }

        if base < tap::BASE + tap::SIZE && tap::BASE < end {
            return Err(invalid("it overlaps the tap device"));
        }

        let pages = HostPages::new(size)?;
        let region = Region {
            base,
            perms,
            is_image,
            pages,
        };
        // The log does not know this region.
        if ram.log.get_mut().is_some() {
            ram.stop_log(&self.hv)?;
        }
        region.map(&self.hv, perms)?;
        ram.regions.push(region);
        Ok(())
    }

    /// Remove the RAM region that starts at `base`, discarding its contents.
    pub fn unmap_ram(&mut self, base: u64) -> Result<()> {
        self.check_sound()?;
        let ram = self.ram.get_mut();
        let mut regions = ram.regions.iter();
        let index = regions
            .position(|r| r.base == base)
            .ok_or(Error::OutOfBounds { ipa: base, len: 0 })?;
        if ram.log.get_mut().is_some() {
            ram.stop_log(&self.hv)?;
        }
        // The host pages are released only after the guest has lost access.
        ram.regions[index].unmap(&self.hv)?;
        ram.regions.swap_remove(index);
        Ok(())
    }

    /// Copy guest RAM at `ipa` into `buf`.
    pub fn read(&self, ipa: u64, buf: &mut [u8]) -> Result<()> {
        self.check_sound()?;
        self.ram.borrow().read(ipa, buf)
    }

    /// Copy `data`, which may be code, into guest RAM at `ipa`.
    pub fn write(&self, ipa: u64, data: &[u8]) -> Result<()> {
        self.check_sound()?;
        self.ram.borrow_mut().write(ipa, data)
    }

    /// Whether RAM is mapped at `ipa`, whatever its permissions.
    pub fn is_ram(&self, ipa: u64) -> bool {
        !self.condemned.get() && self.ram.borrow().locate(ipa, 1).is_ok()
    }

    /// Whether the `len` bytes at `ipa` are RAM that the guest may write to.
    pub fn is_guest_writable(&self, ipa: u64, len: usize) -> bool {
        !self.condemned.get() && self.ram.borrow().is_guest_writable(ipa, len)
    }

    /// Whether the page at `base` is one that the host has mapped for a device, by itself and
    /// with exactly these permissions. Other RAM can be at the same address.
    pub(crate) fn is_device_page(&self, base: u64, perms: Perms) -> bool {
        !self.condemned.get() && self.ram.borrow().is_device_page(base, perms)
    }

    /// Where the region is that starts at `base`, if the host has mapped one there with
    /// `perms`. A segment of a kernel is none.
    pub(crate) fn host_region(&self, base: u64, perms: Perms) -> Option<Range<u64>> {
        self.check_sound().ok()?;
        let ram = self.ram.borrow();
        let mut regions = ram.regions.iter();
        let region = regions.find(|r| r.base == base && r.perms == perms && !r.is_image)?;
        Some(base..base + region.pages.len() as u64)
    }

    /// The guest physical addresses of all RAM, one range for each region.
    pub fn ram_ranges(&self) -> Vec<Range<u64>> {
        if self.condemned.get() {
            return Vec::new();
        }
        self.ram.borrow().ranges()
    }

    /// A copy of all RAM as it is now, and the moment that this is. From then on it
    /// is noted what changes, so that [`Self::undo`] only has to undo that.
    pub(crate) fn snapshot_ram(&self) -> Result<(Ram, Moment)> {
        let mut live = self.ram.borrow_mut();
        let now = live.now();
        if live.is_deep() {
            let mut flat = live.flatten()?;
            flat.begin_log(now.clone());
            drop(live);
            self.swap_ram(&mut flat)?;
            live = self.ram.borrow_mut();
        }
        let copy = live.snapshot()?;
        live.start_log(&self.hv, now.clone(), &self.condemned)?;
        live.add_layer();
        Ok((copy, now))
    }

    /// Which pages [`Self::undo`] has to get back, if that is known.
    pub(crate) fn changed_since(&self, moment: &Moment) -> Option<Pages> {
        let ram = self.ram.borrow();
        let log = ram.log.borrow();
        log.as_ref()?.difference(moment)
    }

    /// Get all RAM back to `moment`, when it was that of `earlier`, given the pages that
    /// were [changed since](Self::changed_since). No others are looked at. If this fails,
    /// the contents are as before.
    pub(crate) fn undo(&self, earlier: &Ram, moment: &Moment, changed: &Pages) -> Result<()> {
        let mut live = self.ram.borrow_mut();
        live.take_back(&self.hv, earlier, changed, &self.condemned)?;
        live.begin_log(moment.clone());
        Ok(())
    }

    /// The guest was stopped by an access to `ipa`. Whether it can just try again.
    pub(crate) fn open_page(&self, ipa: u64) -> Result<bool> {
        self.ram.borrow_mut().open_page(&self.hv, ipa)
    }

    /// How many pages of RAM were written to since the last checkpoint was taken, or
    /// rewound to. `None` if there was none.
    pub fn dirty_pages(&self) -> Option<usize> {
        self.check_sound().ok()?;
        Some(self.ram.borrow().log.borrow().as_ref()?.len())
    }

    /// How many copies were made of the RAM, one of the other, since all of it was
    /// copied last. macOS keeps each as a layer that only has the pages that differ, and
    /// lets older generations look for theirs in the layers of later ones. The RAM of a
    /// machine is copied into a single one before there are too many.
    pub fn chain_depth(&self) -> u32 {
        if self.condemned.get() {
            return 0;
        }
        self.ram.borrow().depth()
    }

    /// Merge the layers once there are `limit`, which is [`CHAIN_LIMIT`] by default,
    /// or never. This also applies to copies of the machine.
    pub fn set_chain_limit(&self, limit: Option<u32>) {
        self.ram.borrow_mut().set_chain_limit(limit);
    }

    pub(crate) fn chain_limit(&self) -> Option<u32> {
        self.ram.borrow().chain_limit
    }

    pub(crate) fn resident_pages(&self) -> Result<usize> {
        self.check_sound()?;
        self.ram.borrow().resident_pages()
    }

    pub(crate) fn estimate_resident(&self) -> Result<usize> {
        self.check_sound()?;
        self.ram.borrow().estimate_resident()
    }

    pub(crate) fn note_transfer(&self, from_guest: usize, to_guest: usize) {
        let mut sum = self.transferred.get();
        sum.from_guest = sum.from_guest.saturating_add(from_guest as u64);
        sum.to_guest = sum.to_guest.saturating_add(to_guest as u64);
        self.transferred.set(sum);
    }

    pub(crate) fn pending_transfers(&self) -> Transferred {
        self.transferred.get()
    }

    /// What was transferred since the last call.
    pub(crate) fn take_transferred(&self) -> Transferred {
        self.transferred.take()
    }

    /// Replace all RAM of the VM by `parked`, which receives the previous RAM.
    /// No contents are copied, but taking pages in use away from the guest costs
    /// some time for each. If this fails, nothing has been exchanged, but `parked` can have
    /// lost its RAM, see [`Ram::map`].
    ///
    /// Unmapping also makes the hardware forget the guest's own address
    /// translations: they are cached combined with those of the hypervisor, so
    /// the framework has to invalidate both.
    pub(crate) fn swap_ram(&self, parked: &mut Ram) -> Result<()> {
        let mut live = self.ram.borrow_mut();
        live.unmap(&self.hv, &self.condemned)?;
        if let Err(error) = parked.map(&self.hv, &self.condemned) {
            if !self.condemned.get() && live.map(&self.hv, &self.condemned).is_err() {
                self.condemn();
            }
            return Err(error);
        }
        mem::swap(&mut *live, parked);
        Ok(())
    }
}

impl<B: HypervisorBackend> Drop for Vm<B> {
    fn drop(&mut self) {
        // vCPUs borrow the VM, so they are gone, unless one was leaked. In that case
        // this fails.
        if self.hv.destroy().is_err() {
            // The RAM is still mapped into a guest, so it must stay allocated.
            self.ram.get_mut().leak();
        }
    }
}
