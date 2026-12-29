# Mirror

为 Apple Silicon Mac 与三星 S24 Ultra 定制的投屏工具。优先使用 USB，支持无线调试、底栏控制、音频路由和 Touch ID 辅助解锁。

## 构建

需要 Xcode 命令行工具、Python 3，以及位于 /opt/homebrew 的 scrcpy 5.1、ADB、SDL3、FFmpeg 和 libusb。

运行 `./package.sh`。脚本下载并校验 scrcpy 5.1 官方源码，构建专用客户端，使用 Homebrew 的同版本客户端作为音频助手，在 build 下生成并签名一个新的 Mirror.app。不会替换已安装的应用。可将经过校验的源代码归档预先放入 build/src.tgz 以离线构建。

## 恢复设备绑定

如果本机保留了此前的安装，可在项目根目录执行以下命令后重新构建。

```sh
mkdir -p build
install -m 600 "$HOME/Applications/Mirror.app/Contents/Resources/target" build/target
./package.sh
```

新设备需要先授权 USB 调试，核对设备后将其序列号单独写入 build/target。无线调试需另行配对。切勿提交设备标识、配对信息或 PIN。钥匙串和安全隔区密钥不在仓库中，换机后需重新设置。临时签名变更可能触发钥匙串授权。

scrcpy 上游许可见 packaging/scrcpy-LICENSE。当前版本记录了本次建仓时的源码，早期开发历史未包含在内。
