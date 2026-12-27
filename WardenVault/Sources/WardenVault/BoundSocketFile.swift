#if os(macOS)
import Darwin

/// Identifies the socket file an agent created, so that shutting down removes
/// that file only and never one that has since taken its place.
struct BoundSocketFile {
    private let path: String
    private let device: dev_t
    private let inode: ino_t

    /// Records the socket at `path`. Call right after `bind`. Returns nil when
    /// there is no socket there.
    init?(path: String) {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { return nil }
        self.path = path
        device = st.st_dev
        inode = st.st_ino
    }

    /// Deletes the file if it is still the recorded socket.
    func remove() {
        guard let current = BoundSocketFile(path: path),
              current.device == device, current.inode == inode else { return }
        unlink(path)
    }
}
#endif
