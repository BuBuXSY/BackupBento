# 🔐 BackupBento

给明确选定的配置文件做加密备份，预览内容清单并对比快照，不自动解包或恢复。Encrypted configuration backups with read-only previews and snapshot diffs.

## 📦 安装 / Setup

需要 Linux（含 WSL，须挂载 `/proc`）、Git、Python 3.9+，以及 [age 和 age-keygen](https://github.com/FiloSottile/age)。适用于具备这些依赖的 OpenWrt 设备；原生 Windows 和 macOS 不支持。/ Linux or WSL with procfs; OpenWrt only if the necessary tools and storage are available. Not for native Windows or macOS.

```sh
git clone https://github.com/BuBuXSY/BackupBento.git
cd BackupBento
command -v age age-keygen
```

如果尚未安装 age，使用系统已有的可信软件源。在 Debian/Ubuntu 上可用 `sudo apt install age`。日常备份与下面的示例都无需 root。/ Install age via a trusted system package source; normal operation does not need root.

## 🚀 在临时目录试用 / Demo with disposable files

从仓库根目录运行。示例仅创建临时配置、测试密钥和加密归档，不读取或修改真实系统配置。/ Run from the checkout. This uses only temporary demo files.

```sh
(
  set -eu
  umask 077
  demo="$(mktemp -d)"
  mkdir "$demo/config"
  age-keygen -o "$demo/identity.txt"
  recipient="$(age-keygen -y "$demo/identity.txt")"
  printf 'enabled=false\n' > "$demo/config/service.conf"

  python3 backupbento.py create --root "$demo/config" \
    --recipient "$recipient" --output "$demo/before.tar.age" service.conf
  python3 backupbento.py preview --archive "$demo/before.tar.age" \
    --identity "$demo/identity.txt" --compare-root "$demo/config"

  printf 'enabled=true\n' > "$demo/config/service.conf"
  python3 backupbento.py create --root "$demo/config" \
    --recipient "$recipient" --output "$demo/after.tar.age" service.conf
  python3 backupbento.py diff --before "$demo/before.tar.age" \
    --after "$demo/after.tar.age" --identity "$demo/identity.txt"

  printf 'Demo files: %s\n' "$demo"
)
```

第一次预览应显示 `comparison: "same"`。最终差异应显示 `service.conf` 为 `changed`、`content_changed: true`、`mode_changed: false`。不再需要时，可手动清理打印出的示例目录；请勿把测试密钥用到正式备份。/ Expect same on preview and a content-only change in diff. Keep the disposable test key separate from production keys.

## 🔍 如何解读结果 / Interpreting the JSON

| 命令 / Command | 结果 / Result |
| --- | --- |
| create | 写出一个新的加密归档。不覆盖已有文件。/ Writes a new encrypted archive, never overwrites. |
| preview | 列出路径、大小和普通权限位。传入 `--compare-root` 还会显示 `same`、`different`、`missing` 或 `unavailable`。/ Lists metadata; optionally compares with a local directory. |
| diff | 列出 `added`、`removed`、`changed` 与未变数量。`removed` 仅指路径在后面的快照中不存在。/ Changes between two archives; removed does not imply device deletion. |

`diff` 比较文件内容和普通权限位，不比较时间戳、所有者或扩展属性。新快照换了密钥时，传入 `--after-identity /path/to/second-key.txt`。任一归档认证失败就不输出部分差异。/ Diff compares bytes and ordinary mode bits, not timestamps, owners or extended attributes. No partial diff is emitted if either archive fails authentication.

退出码：0 成功，1 备份或校验失败，2 CLI 用法错误。/ Exit codes: 0 success, 1 backup or verification failure, 2 usage error.

## ⚠️ 边界与密钥 / Safety and limits

- 只接收相对于指定根目录的普通文件，最多 200 个、合计 64 MiB；不递归、不跟随符号链接、不读取设备文件。/ Explicit relative paths only; 200 files, 64 MiB of source data, no recursion, symlinks or devices.
- 只把密文写入磁盘，归档权限为 0600。预览和对比不解包、不恢复、不删除，不输出原文或哈希，但会显示文件名。/ Ciphertext only on disk; archives are mode 0600. Read-only reports show paths but not contents or hashes.
- 使用原生 age X25519 公钥与私钥。私钥仅自己可读，安全存放，勿提交 Git。加密不证明备份由谁创建；只处理可信来源的归档。/ Use native age X25519 keys and keep identity files private and out of Git. Encryption does not prove who created the backup.
- 选可信的备份目录，并在文件稳定时备份。依赖该备份前，另行验证恢复流程。/ Backup from stable files into a trusted directory; verify your recovery process separately.

## 🧪 运行测试 / Run tests

```sh
command -v age age-keygen && python3 -m unittest -v
```

测试使用临时文件及真实 age 加解密；缺少 age 时，测试本身会跳过。/ Tests exercise real age encryption using temporary data and skip if age is absent.
