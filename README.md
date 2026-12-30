# Mirror

Mirror 是基于 [scrcpy 5.1](https://github.com/Genymobile/scrcpy/tree/v5.1) 的 macOS 投屏与控制工具，通过 USB 或无线 ADB 连接 Android 设备，支持键盘输入、触控板手势、屏幕控制和音频路由。

当前版本采用单设备绑定，已在 Apple Silicon Mac 与三星 Galaxy S24 Ultra 上验证。窗口尺寸、部分设备发现逻辑和锁屏界面识别针对该机型实现，其他设备的兼容性尚未验证。

## 功能

- **连接管理**：启动时优先使用已授权的 USB 连接，无法建立有线连接时尝试无线调试。
- **窗口布局**：随设备方向切换横竖屏布局，支持在屏幕左侧或右侧贴靠。
- **输入控制**：通过 UHID 模拟外接键盘，由 Android 端输入法处理文字输入。触控板支持滑动和双指缩放。
- **屏幕控制**：可在保持投屏的同时关闭设备显示屏。熄屏不会主动锁定设备，锁屏与解锁操作位于「更多操作」菜单。
- **音频路由**：默认在亮屏时由手机播放，熄屏时转至 Mac。检测到手机已连接蓝牙媒体设备时，保留手机端播放。
- **截图与文件传输**：底栏截图按钮调用 Android 系统截图，图片保存至手机相册。将普通文件拖入投屏窗口可传至手机的「下载」目录，拖入 APK 则会尝试安装。

## 构建与运行

### 环境要求

- Apple Silicon Mac，已安装 Xcode 命令行工具和 Python 3。
- Homebrew 安装路径为 `/opt/homebrew`，提供 scrcpy **5.1**、ADB、SDL3、FFmpeg 和 libusb。构建脚本会校验本机 scrcpy 版本。
- 目标设备已开启 USB 调试并授权当前 Mac。使用无线连接还需单独完成无线调试配对。

### 绑定设备

在项目根目录执行 `adb devices -l`，确认目标 USB 设备的状态为 `device`。将其序列号写入 `build/target`，文件仅包含一行英文字母和数字。请将下方占位符替换为实际序列号。

```sh
mkdir -p build
printf '%s\n' '<USB_SERIAL>' > build/target
chmod 600 build/target
```

如果已在 `~/Applications` 安装绑定过同一设备的 Mirror，可直接从原安装包恢复绑定，替代上述步骤。

```sh
mkdir -p build
install -m 600 "$HOME/Applications/Mirror.app/Contents/Resources/target" build/target
```

### 生成应用

在项目根目录运行 `./package.sh`。脚本下载并校验 scrcpy 5.1 源码，编译定制客户端，将本机同版本 scrcpy 作为音频助手打包，并对应用进行本地签名和校验。若已备有对应版本的源码归档，可将其放在 `build/src.tgz`，复用同一校验流程。

构建产物位于 `build/package.*/Mirror.app`，可直接打开。每次构建使用独立目录，不会覆盖已安装的应用。缺少 `build/target` 时仅能验证构建，生成的应用无法连接设备。

### 无线连接

首次使用时，在手机「开发者选项 → 无线调试」中完成与 Mac 的 ADB 配对。配对后，Mirror 会尝试发现并连接已绑定的设备。自动发现失败时，可在重连窗口输入「无线调试」主页显示的 IP 地址和连接端口。

无线调试服务重启后，连接端口可能变化。配对窗口提供的端口和配对码仅用于配对。

## 快捷键与手势

以下操作在投屏画面获得焦点后生效。应用内可通过「更多操作 → 快捷键一览」查看。

| 按键或手势 | 功能 |
| --- | --- |
| 双指滑动 | 滚动或翻页 |
| 双指捏合 / 张开 | 以指针位置为中心缩放 |
| Control + 按住拖动 | 绕画面中心缩放或旋转 |
| 右 Option + 方向键 | 在指针所在区域模拟定向滑动 |
| 左 Option + O | 关闭设备显示屏 |
| 左 Option + Shift + O | 点亮设备显示屏 |
| 左 Option + H | 返回主屏幕 |
| 左 Option + B | 返回上一级 |
| 左 Option + S | 显示最近任务 |
| 左 Option + N | 展开通知栏 |
| 左 Option + Shift + N | 收起通知栏 |
| 左 Option + Z | 暂停投屏画面 |
| 左 Option + Shift + Z | 恢复投屏画面 |

## 安全与隐私

- Touch ID 辅助解锁为可选功能，当前适用于启用自动确认的 4–6 位数字 PIN。Mac 上已登记的指纹均可用于授权。Mirror 使用安全隔区密钥保护 PIN，密文保存在本机钥匙串中。重新签名后可能需要再次授权，更换 Mac 后需重新配置。
- Mirror 默认关闭 scrcpy 的剪贴板自动同步。设备截图仅由手机端保存，Mirror 不在 Mac 上另存副本。
- 构建脚本会将设备序列号写入应用包。请勿公开分发已绑定设备的构建产物，或将设备标识、配对信息及 PIN 提交至仓库。

## 上游项目

Mirror 使用 [scrcpy](https://github.com/Genymobile/scrcpy) 的定制客户端和音频组件。上游许可见 [scrcpy-LICENSE](packaging/scrcpy-LICENSE)。
