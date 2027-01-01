//! The pages of the program's own file that are in memory.
//!
//! A debugger's breakpoints are changes to those pages, so [`unmap`] removes the ones set before.

#[cfg(target_os = "linux")]
use std::ffi::{c_int, c_void};

/// Unmaps the program's code and constants. The kernel maps a page again, from its page cache, when
/// something uses it.
///
/// Starting and loading a configuration run megabytes of code that serving requests does not, and
/// the kernel keeps those pages in this process until memory is short. After this only what serves
/// comes back.
pub(super) fn unmap() {
    // SAFETY: `of_program` is called with a valid `info` before this returns.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::dl_iterate_phdr(Some(of_program), std::ptr::null_mut())
    };
}

/// Stops after the first object, which is the program itself.
#[cfg(target_os = "linux")]
unsafe extern "C" fn of_program(
    info: *mut libc::dl_phdr_info,
    _size: usize,
    _data: *mut c_void,
) -> c_int {
    // SAFETY: the caller passes a valid `info`, whose headers stay mapped while the program runs.
    let (base, headers) = unsafe {
        let info = &*info;
        let headers = std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum.into());
        (info.dlpi_addr as usize, headers)
    };
    // SAFETY: no memory is touched.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    for header in headers {
        if header.p_type != libc::PT_LOAD || header.p_flags & libc::PF_W != 0 {
            continue;
        }
        let start = base + header.p_vaddr as usize;
        let end = (start + header.p_memsz as usize).next_multiple_of(page);
        let start = start - start % page;
        // SAFETY: nothing ever wrote to these pages, because the segment is not writable, so each
        // reads the same when the kernel maps it from the file again.
        unsafe { libc::madvise(start as *mut c_void, end - start, libc::MADV_DONTNEED) };
    }
    1
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::ops::Range;

    /// The addresses of this program's code and how much of it is mapped, in KiB.
    fn code() -> (Range<usize>, usize) {
        let program = std::env::current_exe().unwrap();
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut lines = smaps.lines();
        let mapping = lines
            .find(|l| l.contains(" r-xp ") && l.ends_with(program.to_str().unwrap()))
            .unwrap();
        let (start, end) = mapping.split(' ').next().unwrap().split_once('-').unwrap();
        let address = |hex| usize::from_str_radix(hex, 16).unwrap();
        let mapped = lines.find_map(|l| l.strip_prefix("Rss:")).unwrap();
        let mapped = mapped.trim().strip_suffix(" kB").unwrap();
        (address(start)..address(end), mapped.parse().unwrap())
    }

    #[test]
    fn code_that_nothing_runs_leaves_memory() {
        for page in code().0.step_by(4096) {
            // SAFETY: an address in this program's code, which is readable.
            unsafe { (page as *const u8).read_volatile() };
        }
        let whole = code().1;
        super::unmap();
        let left = code().1;
        assert!(left < whole, "all {whole} KiB are still mapped");
    }
}
