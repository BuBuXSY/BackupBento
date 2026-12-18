# 🔐 BackupBento

加密备份与恢复前预览。Encrypted config backups and restore previews, without an automatic restore command.

## 🚀 本地试用 / Quick start

Requires Linux or WSL (procfs), Python 3.9+, and the [official age/age-keygen tools](https://github.com/FiloSottile/age) already installed. On OpenWrt, use only if these are available for your device and you have sufficient storage. No background service and no network calls.

    umask 077
    age-keygen -o backup-key.txt
    age-keygen -y backup-key.txt
    mkdir -p example-config
    printf 'enabled=true\n' > example-config/service.conf
    python3 backupbento.py create --root example-config --recipient YOUR_AGE1_RECIPIENT --output example.tar.age service.conf
    python3 backupbento.py preview --archive example.tar.age --identity backup-key.txt --compare-root example-config
    python3 -m unittest -v

把 YOUR_AGE1_RECIPIENT 替换为 age-keygen -y 输出的公钥。私钥请另存安全位置，不放进 Git 仓库或和唯一一份备份放在一起。请勿以 root 身份运行；先用样例验证。CLI 只备份明确列出的普通文件，不递归、不跟随符号链接、不备份设备文件；不会覆盖已有归档。上限 200 个文件、总大小 64 MiB。

Replace YOUR_AGE1_RECIPIENT with the public key. Keep the private identity safe and separate. Only explicitly named regular files are read; no directory recursion, symlinks or special files. The tar stream is encrypted directly through age, never written as a plaintext archive. New ciphertext files have mode 0600. Both create and preview return JSON. Preview lists names, sizes, permissions and optional local comparisons after decryption succeeds, never file contents or an on-disk extraction.

⚠️ 加密保护内容，不证明备份由谁创建；仅预览可信来源的备份。预览会显示文件名。Age recipient encryption protects confidentiality and integrity but does not authenticate the backup author's identity. Preview metadata may itself be sensitive. Use a trusted destination directory, keep file sets stable during the backup or originate from filesystem snapshots, and test recovery separately before relying on it.

## 🔎 对比两个加密快照 / Diff two encrypted snapshots

    python3 backupbento.py diff --before old.tar.age --after new.tar.age --identity backup-key.txt

若新快照换了密钥，可加 --after-identity second-key.txt。两个归档都完成认证后才输出新增、移除、内容变化、权限变化和未变数量。不会输出摘要哈希、文件内容，不解包、不修改、不删除文件。时间戳不参与比较。「移除」只表示某路径在新归档里不存在，不代表它已从设备删除。

Use --after-identity if the later archive was encrypted to a different key. Both archives must authenticate before JSON is emitted; no extraction, repair or deletion occurs. Diff compares file bytes and ordinary permission bits, not timestamps. Removed refers only to absence in the later backup's explicit allowlist.
