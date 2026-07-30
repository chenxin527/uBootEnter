# uBootEnter - U-Boot 启动中断工具

## 项目简介

通过网络中断 U-Boot 自动启动流程（参考 BreedEnter），中断成功后会自动打开系统默认浏览器并跳转到 U-Boot Web 界面。

配套 U-Boot 项目：[https://github.com/chenxin527/uboot-qsdk12.5-build](https://github.com/chenxin527/uboot-qsdk12.5-build)。

注：该脚本仅在 Windows 上测试可用，Linux 下可能不可用。

## 快速开始

程序主体为 Python 脚本 uBootEnter.py，因此需要本地有 Python 3 运行环境，并安装需要的依赖。不想配置 Python 环境的，请前往下载 Release 中我打包好 Python 环境的版本（Npcap 需自行到官网下载安装）。

### 1. 安装 Python 依赖

```
pip install scapy requests colorama
```

### 2. 安装 Npcap（Windows）

Windows 需要安装 Npcap，官网下载地址：[https://npcap.com/#download](https://npcap.com/#download)。

### 3. 运行脚本

先运行此脚本，再给路由器通电。默认在所有物理网卡上启用探测。

```
python uBootEnter.py
```

## 截图示例

示例机型为京东云亚瑟。

![运行脚本](./screenshots/run_script.png)

![访问 U-Boot Web](./screenshots/uboot_web.png)

## 其他

U-Boot 会在 autoboot 倒计时期间检测中断数据包，因此建议将环境变量 bootdelay 修改为 3 及以上，给 U-Boot 预留足够的检测时间，提高成功率。
