"""Create encrypted backups from an explicit allowlist; preview without restoring."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
import tarfile

MAX_FILES = 200
MAX_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE = MAX_BYTES + MAX_FILES * 8192 + 1_048_576


def relative(name):
    parts = name.split("/")
    if name.startswith("/") or "\\" in name or any(
        p in {"", ".", ".."} or any(ord(c) < 32 or ord(c) == 127 for c in p) for p in parts
    ) or len(name.encode("utf-8")) > 1024:
        raise ValueError("paths must be clean relative POSIX paths")
    return parts


def open_dir(path):
    # Walk from /, never follow symlinks at any level. Reject normalized '..'.
    path = os.fspath(path)
    if ".." in path.split("/"):
        raise ValueError("parent traversal is not allowed")
    absolute = os.path.abspath(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in PurePosixPath(absolute).parts[1:]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_file(root_fd, name):
    parts = relative(name)
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        # O_NONBLOCK avoids waiting on an attacker-controlled FIFO.
        out = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        if not stat.S_ISREG(os.fstat(out).st_mode):
            os.close(out)
            raise ValueError("only regular files may be used")
        return os.fdopen(out, "rb")
    finally:
        os.close(fd)


@contextlib.contextmanager
def directory(path):
    fd = open_dir(path)
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def age(*args, **kwargs):
    with subprocess.Popen(["age", *args], stderr=subprocess.DEVNULL, **kwargs) as proc:
        try:
            yield proc
            if proc.wait(timeout=15):
                raise ValueError("age failed; check recipient, identity, archive and key compatibility")
        except BaseException:
            if proc.poll() is None:
                proc.kill()
            raise


def create(args):
    output_parent, output_name = os.path.split(args.output)
    if not output_name.endswith(".tar.age") or relative(output_name) != [output_name]:
        raise ValueError("output must be named *.tar.age")
    if not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", args.recipient):
        raise ValueError("use one native X25519 age recipient (age1...)")
    if len(args.files) > MAX_FILES or len(set(args.files)) != len(args.files):
        raise ValueError("too many files or duplicate allowlist entries")
    for name in args.files:
        relative(name)
    temp = ".backupbento-" + secrets.token_hex(12)
    with directory(args.root) as root, directory(output_parent or ".") as dest:
        try:
            os.stat(output_name, dir_fd=dest, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("output already exists; refusing overwrite")
        # Only ciphertext ever reaches the output file. Publish by exclusive link
        # after age succeeds; a failure cannot replace an existing backup.
        out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dest)
        try:
            total = 0
            with os.fdopen(out, "wb") as cipher:
                with age("-r", args.recipient, stdin=subprocess.PIPE, stdout=cipher) as proc:
                    with proc.stdin, tarfile.open(mode="w|", fileobj=proc.stdin, format=tarfile.PAX_FORMAT) as tar:
                        for name in args.files:
                            with open_file(root, name) as file:
                                before = os.fstat(file.fileno())
                                total += before.st_size
                                if total > MAX_BYTES:
                                    raise ValueError("allowlist exceeds the 64 MiB plaintext budget")
                                member = tarfile.TarInfo(name)
                                member.size = before.st_size
                                member.mode = stat.S_IMODE(before.st_mode) & 0o777
                                member.mtime = int(before.st_mtime)
                                tar.addfile(member, file)
                                after = os.fstat(file.fileno())
                                if (before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (
                                    after.st_mtime_ns, after.st_ctime_ns, after.st_size
                                ):
                                    raise ValueError("source changed during backup; retry on a stable snapshot")
                cipher.flush()
                os.fsync(cipher.fileno())
            os.link(temp, output_name, src_dir_fd=dest, dst_dir_fd=dest, follow_symlinks=False)
            os.fsync(dest)
        finally:
            os.unlink(temp, dir_fd=dest)
    return {"schema_version": 1, "files": len(args.files), "plaintext_bytes": total, "encrypted": True}


def digest(file, limit):
    count = 0
    h = hashlib.sha256()
    while True:
        block = file.read(65536)
        if not block:
            return h.hexdigest()
        count += len(block)
        if count > limit:
            raise ValueError("file exceeds comparison limit")
        h.update(block)


class BoundedReader:
    def __init__(self, file):
        self.file = file
        self.read_bytes = 0

    def read(self, n):
        part = self.file.read(min(n, MAX_ARCHIVE - self.read_bytes + 1))
        self.read_bytes += len(part)
        if self.read_bytes > MAX_ARCHIVE:
            raise ValueError("archive exceeds size limit")
        return part


def inspect_archive(archive, identity, compare_root=None):
    """Return metadata and internal signatures only after age authenticates all input."""
    parent, name = os.path.split(archive)
    key_parent, key_name = os.path.split(identity)
    rows, signatures, total = [], {}, 0
    with directory(parent or ".") as folder, open_file(folder, name) as cipher:
        if os.fstat(cipher.fileno()).st_size > MAX_ARCHIVE + 1_048_576:
            raise ValueError("encrypted archive exceeds size limit")
        with directory(key_parent or ".") as key_dir, open_file(key_dir, key_name) as key:
            if os.fstat(key.fileno()).st_mode & 0o077:
                raise ValueError("identity file must not be readable by group/others (chmod 600)")
            data = key.read(4097)
            entries = [line for line in data.splitlines() if line and not line.startswith(b"#")]
            if len(data) > 4096 or len(entries) != 1 or not re.fullmatch(
                rb"AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}", entries[0]
            ):
                raise ValueError("identity must contain exactly one unencrypted native X25519 age key")
            key.seek(0)
            # Linux procfs FD keeps age tied to the checked open file, not its pathname.
            fd = key.fileno()
            with age("-d", "-i", f"/proc/self/fd/{fd}", stdin=cipher, stdout=subprocess.PIPE,
                     pass_fds=(fd,)) as proc, proc.stdout:
                reader = BoundedReader(proc.stdout)
                with contextlib.ExitStack() as stack:
                    root = stack.enter_context(directory(compare_root)) if compare_root else None
                    with tarfile.open(fileobj=reader, mode="r|") as tar:
                        for member in tar:
                            relative(member.name)
                            if (not member.isreg() or member.issparse() or member.size < 0
                                    or member.name in signatures or len(rows) >= MAX_FILES):
                                raise ValueError("unsupported archive entry")
                            total += member.size
                            if total > MAX_BYTES:
                                raise ValueError("archive exceeds plaintext budget")
                            with tar.extractfile(member) as file:
                                archived_hash = digest(file, member.size)
                            mode = member.mode & 0o777
                            signatures[member.name] = (archived_hash, mode)
                            row = {"path": member.name, "bytes": member.size, "mode": oct(mode)}
                            if root is not None:
                                try:
                                    with open_file(root, member.name) as current:
                                        info = os.fstat(current.fileno())
                                        same = info.st_size == member.size and digest(current, member.size) == archived_hash
                                        row["comparison"] = ("same" if same and
                                            stat.S_IMODE(info.st_mode) == mode else "different")
                                except FileNotFoundError:
                                    row["comparison"] = "missing"
                                except (OSError, ValueError):
                                    row["comparison"] = "unavailable"
                            rows.append(row)
                    # Drain before waiting so age authenticates through its final chunk.
                    while reader.read(65536):
                        pass
    return {"schema_version": 1, "files": rows, "plaintext_bytes": total, "writes": False}, signatures


def preview(args):
    report, _ = inspect_archive(args.archive, args.identity, args.compare_root)
    return report


def diff_snapshots(args):
    _, before = inspect_archive(args.before, args.identity)
    _, after = inspect_archive(args.after, args.after_identity or args.identity)
    changes, unchanged = [], 0
    for path in sorted(before.keys() | after.keys()):
        if path not in before:
            changes.append({"path": path, "status": "added"})
        elif path not in after:
            changes.append({"path": path, "status": "removed"})
        else:
            old_content, old_mode = before[path]
            new_content, new_mode = after[path]
            if (old_content, old_mode) == (new_content, new_mode):
                unchanged += 1
            else:
                changes.append({"path": path, "status": "changed", "content_changed": old_content != new_content,
                                "mode_changed": old_mode != new_mode})
    return {"schema_version": 1, "changes": changes, "unchanged": unchanged, "writes": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    save = sub.add_parser("create", help="encrypt explicit root-relative files into a new archive")
    save.add_argument("--root", required=True)
    save.add_argument("--recipient", required=True)
    save.add_argument("--output", required=True)
    save.add_argument("files", nargs="+")
    plan = sub.add_parser("preview", help="list or compare; never restore or extract onto disk")
    plan.add_argument("--archive", required=True)
    plan.add_argument("--identity", required=True)
    plan.add_argument("--compare-root")
    diff = sub.add_parser("diff", help="compare two authenticated backups without extracting")
    diff.add_argument("--before", required=True)
    diff.add_argument("--after", required=True)
    diff.add_argument("--identity", required=True)
    diff.add_argument("--after-identity", help="use a different age identity for the after archive")
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux"):
        parser.exit(1, "BackupBento: Linux (including WSL) with procfs is required\n")
    try:
        result = {"create": create, "preview": preview, "diff": diff_snapshots}[args.command](args)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except FileNotFoundError as exc:
        print("BackupBento: age is not installed" if exc.filename == "age" else "BackupBento: required input not found", file=sys.stderr)
    except (OSError, tarfile.TarError, subprocess.SubprocessError):
        print("BackupBento: could not read, encrypt or verify the requested files", file=sys.stderr)
    except ValueError as exc:
        print(f"BackupBento: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
