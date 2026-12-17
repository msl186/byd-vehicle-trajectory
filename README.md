# BYD 行车轨迹私有服务器（Docker 一键部署）

把「取定位」从手机搬到自己的 NAS / 软路由：服务器用**车主账号**（或车机钥匙扫码会话）直连比亚迪云端，
按路况变速取点，自己存 SQLite，出门在外用手机浏览器或自建 App 看轨迹。

解决的典型问题：**授权账号在官方 App 里能看到车，但第三方取不到定位**——因为授权身份过不了云端
的车主认证（`code=240`）。把这活交给服务器，手机端只读自己的服务器即可。

```
                 ┌──────────────┐
 车机 ──► 比亚迪云端 ──(AES 信封)──► │  byd-tracker │ ──► SQLite(/data/tracker.db)
                 └──────────────┘        │
                                         ├──► 网页数据台  /viewer
                                         ├──► 地图回放    /map
                                         └──► 只读 API    /api/*
```

## 功能

| 模块 | 说明 |
|---|---|
| 取点 | 账户域（车主账号）与扫码域（车机钥匙会话）双通道，`poll_domain=auto` 自动择优 |
| 轨迹 | 自动切分行程（起终点、里程、电量变化），地图回放 |
| 车况 | 胎压 / 电量 / 续航快照，可设自动刷新间隔；电池「充电中 / 已充满」实时跟着 SOC 走 |
| 签到 | 云端「每日签到 + 积分查询」，每天 **05:00** 后自动试一次，云端繁忙退避重试，页面常驻显示总积分 |
| 休眠 | 多时段定时休眠；休眠段内检测到车辆启动可临时恢复记录 |
| 地址 | 高德 Web 服务逆地理编码（经纬度 → 地址，带缓存） |
| 安全 | 除 `/`、`/health`、`/map`、`/viewer` 外都要 `X-Tracker-Secret` 头或 `?secret=` |

## 前置要求

- 一台常年开机的 Linux 主机（NAS / 软路由 / 小主机都行），装好 **Docker + Docker Compose v2**
- 能访问 `*.byd.auto`（比亚迪云端）与 `restapi.amap.com`（可选，用高德才需要）
- 比亚迪 App 的车主账号（手机号 + 密码），或一次车机钥匙扫码授权
- 端口 `8787` 未被占用（可在 `.env` 里改 `PORT`）

## 一键部署（推荐）

```bash
git clone https://github.com/msl186/byd-vehicle-trajectory.git byd-tracker
cd byd-tracker
./install.sh
```

`install.sh` 会：检查 docker → 生成 `.env`（随机 20 位访问密钥）→ 构建镜像 → 启动容器 →
等健康检查 → 打印访问地址与密钥。重复执行是幂等的（不会覆盖已有 `.env`）。

脚本跑完后打开 `http://<主机IP>:8787/?secret=<密钥>`。

## 手动部署

```bash
cp .env.example .env
# 编辑 .env，至少改掉 API_SECRET
docker compose up -d --build
docker compose logs -f --tail 50
```

升级：`git pull && docker compose up -d --build`

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `API_SECRET` | 无（必须设） | 访问密钥；`/`、`/health`、`/map`、`/viewer` 之外全部校验 |
| `PORT` | `8787` | 监听端口 |
| `DB_PATH` | `/data/tracker.db` | SQLite 路径（在挂载卷里） |
| `TZ` | `Asia/Shanghai` | 时区，影响休眠时段与签到时间判断 |
| `WBSK_SO` | `/app/wbsk/libwbsk_crypto_tool.so` | 白盒加密库（扫码域要用） |

数据落在 `./data/tracker.db`，**备份就是拷贝这一个文件**。

## 首次配置

1. 打开 `http://<IP>:8787/?secret=<密钥>`
2. 「车辆」填 VIN、品牌（腾势=`3`），保存
3. 选会话来源，二选一：
   - **车主账号**：填手机号 + 密码 → 登录。会话落库后可长期取点；注意同一账号**在别处重新登录会把它顶掉**（`code=22`）
   - **扫码授权**：手机 App / 网页里出车机钥匙二维码 → 官方 App 扫码确认 → 会话写入服务器
4. `poll_domain` 建议留 `auto`：有账户会话走账户域，否则走扫码域
5. 需要地址显示时，在「高德」填 Web 服务 Key（JS Key + 安全密钥可选）

## 取点域怎么选

| 场景 | 用哪个域 | 现象 |
|---|---|---|
| 车主账号在服务器上登录，且不在别处重新登录 | 账户域 | 最稳，能取点位与车况 |
| 只有授权账号 / 不想把密码放服务器 | 扫码域 | 需要车机钥匙会话（扫码得来），会话有时效（约 2 小时级），过期要重扫 |
| 授权账号直接打云端 | —— | `code=240`：账户域要求车主认证。这是官方限制，不是本项目的 bug |

`6002` 车机离线、`6051` 无卫星、`29` 车况无变化 都是正常业务码，日志里看得到但不影响后续轮询。

## 公网访问（可选）

推荐 Cloudflare Tunnel，不用开端口：

```bash
cloudflared tunnel login
cloudflared tunnel create byd-tracker
cloudflared tunnel route dns byd-tracker track.example.com
```

`~/.cloudflared/config.yml`：

```yaml
tunnel: byd-tracker
credentials-file: /root/.cloudflared/<tunnel-id>.json
ingress:
  - hostname: track.example.com
    service: http://127.0.0.1:8787
  - service: http_status:404
```

`cloudflared tunnel run byd-tracker`，或直接用 compose 里的 `tunnel` 服务。

> 公网暴露时**务必**用强密钥；如需二次防护，可在 Cloudflare 侧加 Access。

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 健康检查（免鉴权） |
| GET | `/api/status` | 轮询状态、账号、最近取点、休眠信息 |
| GET | `/api/trips?limit=15` | 行程列表（起终点、里程、电量变化） |
| GET | `/api/tracks?trip_id=` / `?day=YYYY-MM-DD` | 轨迹点（`secret` 必带） |
| GET | `/api/days` | 每天有多少轨迹点（首页回放日历打点用） |
| GET | `/api/snaps`、`/api/snapcfg` | 车况快照与刷新配置 |
| POST | `/api/session/import` | 推送会话（`domain=account` 或 `watch`，可带 `device` 设备指纹） |
| POST | `/api/account/logout` | 登出车主账号（保留扫码会话） |
| GET | `/api/checkin` | 签到状态、账本、设备指纹 |
| GET | `/api/checkin/points` | 查积分 |
| POST | `/api/checkin/sign` | 立刻签到 |
| GET/POST | `/api/quiet` | 定时休眠（支持多时段 `wins`） |
| GET | `/api/regeo?lat=&lng=` | 逆地理编码 |

所有 `/api/*` 需 `X-Tracker-Secret` 头；浏览器里也可用 `?secret=`。
响应统一带 `Access-Control-Allow-Origin: *`，便于自建 H5 / 看板直连（鉴权仍靠密钥）。

## 补能账本口径（SOC 只认「不减反增」）

补能账本不是读云端「充电状态」，而是从快照的 SOC 序列里推：**SOC 连续上涨 = 一次补能**。

| 情形 | 判定 |
|---|---|
| 相邻快照间隔 ≤ 6 小时，SOC 涨 ≥ 0.5% | 记为充电（正常轮询） |
| 间隔 6 ~ 48 小时，SOC 涨 ≥ 3%，或插枪，或直接到满电 | 记为充电，表格标「跨断档 · 估算」 |
| 间隔 > 48 小时 | 只有插枪或「满电且涨 ≥ 3%」才认，其余宁可不记 |
| 峰值 SOC ≥ 99.5% | 这一段标「已充满」 |
| 最新一份快照仍是上涨末端（90 分钟内） | 标「充电中」 |

每落一份快照，服务端还会算一次「此刻电池」（`充电中 / 已充满 / 放电中 / 静置`）写进
`kv.batt_live`，所以**采集间隔很长（例如 6 / 12 小时）也能立刻看到充满状态**，
不用等整段补能收口。胎压·电池页顶部那行状态下就是它，`/api/snaps` 的 `batt` 字段同源。

## 手机端

- **只读查看**：手机浏览器打开 `https://<域名>/viewer?secret=<密钥>`，或加桌面快捷方式
- **集成进控车 App**：把服务器地址 + 密钥填进去，用 App 已有的登录会话调 `/api/session/import`，
  不需要再扫码同步（见 `docs/integration.md`）

## 排错

| 现象 | 处理 |
|---|---|
| 页面 401 | 密钥不对：URL 带 `?secret=` 或请求头 `X-Tracker-Secret` |
| `code=22` / `224` | 会话被顶掉：在别处重新登录过。重新登录或重扫一次 |
| `code=240` | 授权身份取点：改走扫码域 |
| `code=6002` | 车机离线（熄火休眠），等它上线 |
| `code=2` | 云端限流/参数问题；本项目轮询已按 ≥30s 节流，别手动狂刷 |
| 容器起来了但没点 | `docker compose logs` 看 `last_error`；确认 VIN 与品牌填对 |
| 签到失败 `E_SESSION` | club 域只认账户会话，扫码会话会被拒（这是官方行为） |

## 免责声明

本项目为个人自用的私有化实现，与比亚迪 / 腾势官方无关，不含任何官方密钥或账号。
`wbsk/` 下的白盒加密库与其查找表仅用于兼容自家车辆的私有部署，**请勿商用、勿再分发**；
使用本项目的风险（含账号被风控、车辆数据泄露）由使用者自行承担。

### 本仓库不含什么（信息卫生）

发布/分发前已做过去标识化，仓库里**没有**任何个人数据：

- 无手机号、姓名、VIN、车牌、车型名（页面标题是通用的「行车轨迹 · 私有服务」，车型在网页里自己填）
- 无服务器地址、域名、内网 IP（文档里统一写成 `<你的服务器地址>` / `example.com`）
- 无 `API_SECRET`、Cloudflare Tunnel 凭据、高德 Key（密钥由 `install.sh` 每次随机生成 20 位）
- 无数据库与日志：`.env`、`data/`、`*.db`、`cloudflared/*.json` 都在 `.gitignore` 里

唯一"带内容"的是 `wbsk/`（白盒 AES 库 + 三份查找表/密钥物料）与根目录的 `wbsk_keys.json`
—— 它们是从 App 里导出的**原厂反混淆物料**，不属于个人数据，但属于厂商资产：
要公开仓库就把 `wbsk/`、`wbsk_keys.json`、`wbsk_tables.json`、`seal.dat` 排除掉（此时只剩账户域取点，
扫码域会提示「加密通道不可用」）；要么就放**私有仓库** / 私有 Release 附件，别公开分发。

## 许可

代码部分 MIT（见 `LICENSE`），`wbsk/` 目录除外。
