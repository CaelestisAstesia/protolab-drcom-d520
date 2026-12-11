# ProtoLab Dr.COM D520

Sidravia 维护的 Dr.COM D520 回环 UDP 模拟插件。宿主为 ProtoLab 0.2.0，协议 ID 为 `drcom-d520`。每次运行使用合成账户，宿主负责控制、端口绑定和 PCAPNG 归档。

## 安装和启动

在 Python 3.11 或更新版本的虚拟环境中，一起安装 [ProtoLab 0.2.0 的发行 wheel](https://github.com/CaelestisAstesia/ProtoLab/releases/tag/v0.2.0) 和插件 wheel。将源码包中的 `examples/run.toml` 和 `examples/accounts.json` 复制到新的工作目录。

```sh
python -m pip install ./protolab-0.2.0-py3-none-any.whl ./protolab_drcom_d520-0.1.0-py3-none-any.whl
protolab protocols list
protolab serve --config run.toml
```

在第二个终端查询运行状态并停止服务。

```sh
protolab status --instance instance.json
protolab stop --instance instance.json
protolab trace verify d520.pcapng
```

## 模拟行为

- `legacy` 是默认模式，覆盖挑战、合成账号登录及拒绝、KA1、KA2、注销与会话过期。此模式支持预设故障，或在 TOML 的 `[plugin]` 中以 `scenario_file` 指定合成的故障场景。
- `real` 和 `official` 是两组 UDP 交互模拟，使用 `accounts.json` 的 `server.wire_profile` 选择。模块内容为合成占位数据。两组模式的兼容性范围以合成测试结果为准。
- `status`、`drop_next_keepalive` 和 `keepalive_fixture` 供宿主管理接口驱动本地测试。保活操作针对已出现的回环对端和会话。
- 插件要求账户 JSON 显式设置 `"credentials_are_fictional": true`。

在已安装发行包的环境运行 `python -m unittest discover -s tests -v` 可复验源码包附带的合成测试。

许可证为 AGPL-3.0-only。
