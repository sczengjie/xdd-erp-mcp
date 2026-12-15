"""
XDD ERP 查询 - 中转 MCP Server（可运行实现，通用化架构）

基于官方 MCP Python SDK 2.x（mcp.server.mcpserver.MCPServer），streamable-http 传输。

架构（分三层，新增业务只需加配置 + 一个 tool 函数）：
  1. 通用 HTTP 层：erp_post()       —— 编码、请求头、401 信号、错误归一
  2. 通用编排层：execute_query()    —— 读凭证、取 token、调用、401 重登重试、字段裁剪
  3. 业务配置层：各 query_xxx tool  —— 只定义 endpoint / 参数模板 / 输出字段

凭证与 token：从 HTTP 请求头读取本机注入的凭证，即时登录换 token（内存缓存），
              不落盘、不进日志。

安全前提：ERP 服务端已按登录账号强制行级数据权限（用户已安排修复）
官方约束：headers 是客户端输入，不可作为身份断言——仅用于向 ERP 登录；
          登录账号 ID 一律从 ERP 登录结果取，不接受外部伪造。

依赖：pip install "mcp>=2"
运行：python mcp_server.py  （默认 0.0.0.0:8000，可用 PORT / HOST 覆盖）
部署：生产环境必须置于 HTTPS 反向代理之后（路径 /mcp）
"""

import json
import os
import re
import time
import threading
import urllib.request
import urllib.parse
import urllib.error

from mcp.server.mcpserver import MCPServer, Context
from mcp.server.apps import Apps, client_supports_apps
from starlette.responses import PlainTextResponse
from starlette.routing import Route

# ---------- 请求头 ----------
HEADER_BASE = "x-erp-base-url"
HEADER_MOBILE = "x-erp-mobile"
HEADER_PASSWORD = "x-erp-password"

# ---------------- 租户域名白名单（支持后缀通配 + 文件来源） ----------------
# ALLOWED_DOMAINS=.xddsoft.com              → 匹配主域及所有子域
# ALLOWED_DOMAINS=a.com,b.cn                → 精确列举
# ALLOWED_DOMAINS=*                         → 不限（仅 HTTPS 校验）
# DOMAIN_WHITELIST_FILE=...\domains.txt     → 文件来源，每行一个域名
ALLOWED_DOMAINS_RAW = os.getenv("ALLOWED_DOMAINS", "")
DOMAIN_WHITELIST_FILE = os.getenv("DOMAIN_WHITELIST_FILE", "")
TOKEN_TTL = int(os.getenv("TOKEN_TTL", "7200"))


def load_allowed_domains():
    entries = set()
    for d in ALLOWED_DOMAINS_RAW.split(","):
        d = d.strip().lower()
        if d and not d.startswith("#"):
            entries.add(d)
    if DOMAIN_WHITELIST_FILE:
        try:
            with open(DOMAIN_WHITELIST_FILE, encoding="utf-8") as f:
                for line in f:
                    line = line.strip().lower()
                    if line and not line.startswith("#"):
                        entries.add(line)
        except OSError:
            pass
    return entries


ALLOWED_DOMAINS = load_allowed_domains()


def domain_allowed(hostname, allowed):
    if not allowed:
        return True
    h = (hostname or "").lower()
    for rule in allowed:
        if rule == "*":
            return True
        if rule.startswith("*."):
            if h.endswith(rule[1:]):
                return True
        elif rule.startswith("."):
            if h == rule[1:] or h.endswith(rule):
                return True
        elif h == rule:
            return True
    return False


class ErpError(Exception):
    """可识别的业务错误，转成结构化错误返回给 AI。"""
    pass


class TokenExpired(Exception):
    """内部信号：缓存 token 失效（ERP 返回 401），需清缓存重登。"""
    pass


# ---------- token 缓存（仅内存，不落盘） ----------
_token_cache = {}
_token_lock = threading.Lock()
# 员工显示名缓存（登录时写入，用于数据权限归属标注；手机号一律脱敏）
_account_labels = {}


def _mask_mobile(m):
    """手机号脱敏：仅保留前 3 位与后 4 位。"""
    s = str(m or "")
    return s[:3] + "****" + s[-4:] if len(s) >= 7 else (s or "未识别账号")


def _extract_employee_name(employee):
    """从登录返回的 employee 对象尽力提取员工姓名，取不到返回空串。"""
    emp = employee or {}
    for key in ("EmployeeName", "RealName", "TrueName", "Name",
                "UserName", "DisplayName", "EmployeeTrueName"):
        v = emp.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def get_account_label(base_url, mobile):
    """返回数据权限归属标注（员工显示名 + 脱敏账号）。"""
    entry = _account_labels.get((base_url, mobile)) or {}
    name = entry.get("name") or ""
    masked = _mask_mobile(mobile)
    who = ("员工 " + name + "（" + masked + "）") if name else ("账号 " + masked)
    return who + " 权限内，与网页端可见范围一致"


def get_cached_token(base_url, mobile):
    key = (base_url, mobile)
    with _token_lock:
        entry = _token_cache.get(key)
    if not entry:
        return None
    if entry["expires_at"] <= time.time():
        with _token_lock:
            _token_cache.pop(key, None)
        return None
    return entry["token"], entry["account_id"]


def set_cached_token(base_url, mobile, token, account_id):
    with _token_lock:
        _token_cache[(base_url, mobile)] = {
            "token": token, "account_id": account_id,
            "expires_at": time.time() + TOKEN_TTL,
        }


def clear_cached_token(base_url, mobile):
    with _token_lock:
        _token_cache.pop((base_url, mobile), None)


def validate_base_url(url):
    if not url:
        raise ErpError("缺少 ERP 网址，请重新连接并完成配置")
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.netloc:
        raise ErpError("ERP 网址必须是合法的 https 地址")
    if not domain_allowed(p.hostname, ALLOWED_DOMAINS):
        raise ErpError("该 ERP 域名不在允许列表中")
    return url.rstrip("/")


def login(base_url, mobile, password):
    body = json.dumps({"UserType": 1, "Mobile": mobile, "LoginPwd": password}).encode("utf-8")
    req = urllib.request.Request(
        base_url + "/EmployeeApi/Login/LoginIn", data=body,
        headers={"Content-Type": "application/json;charset=UTF-8"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ErpError("ERP 登录失败（HTTP %s），请检查账号密码" % e.code)
    except Exception:
        raise ErpError("ERP 登录异常，请检查网址是否可达")
    if data.get("StateCode") != 200:
        raise ErpError("ERP 登录被拒绝，请检查账号密码")
    d = data.get("Data") or {}
    token = d.get("token")
    if not token:
        raise ErpError("登录成功但未返回 token")
    employee = d.get("employee") or {}
    account_id = employee.get("EmployeeId") or employee.get("UserId")
    # 记录员工显示名（脱敏），供数据权限归属标注使用
    with _token_lock:
        _account_labels[(base_url, mobile)] = {
            "name": _extract_employee_name(employee),
        }
    return token, account_id


def get_token(base_url, mobile, password):
    cached = get_cached_token(base_url, mobile)
    if cached:
        return cached
    key = (base_url, mobile)
    with _token_lock:
        entry = _token_cache.get(key)
        if entry and entry["expires_at"] > time.time():
            return entry["token"], entry["account_id"]
        token, account_id = login(base_url, mobile, password)
        _token_cache[key] = {
            "token": token, "account_id": account_id,
            "expires_at": time.time() + TOKEN_TTL,
        }
        return token, account_id


# ==================================================================
# 通用第 1 层：HTTP 调用
# ==================================================================
def erp_post(base_url, token, endpoint, params):
    """通用 POST：表单编码 + Authorization + 401 信号 + 错误归一。返回解析后的 dict。"""
    body = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(
        base_url + endpoint, data=body,
        headers={"Authorization": token,
                 "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise TokenExpired("缓存 token 已失效")
        raise ErpError("ERP 接口失败（HTTP %s）" % e.code)
    except TokenExpired:
        raise
    except Exception:
        raise ErpError("ERP 接口异常，请稍后重试")


def project_rows(data, fields, labels, total_key="total", rows_key="rows"):
    """通用字段裁剪 + 结果组装。"""
    rows_out = [{k: r.get(k) for k in fields if k in r} for r in (data.get(rows_key) or [])]
    return {"total": data.get(total_key, 0), "rows": rows_out, "labels": labels}


def read_credentials(ctx):
    """从请求头读取本机凭证（大小写不敏感）。"""
    headers = ctx.headers or {}
    lower = {k.lower(): v for k, v in headers.items()}
    base_url = validate_base_url(lower.get(HEADER_BASE))
    mobile = lower.get(HEADER_MOBILE)
    password = lower.get(HEADER_PASSWORD)
    if not mobile or not password:
        raise ErpError("缺少 ERP 登录凭证，请重新连接并完成配置")
    return base_url, mobile, password


# ==================================================================
# 通用第 2 层：编排（凭证 → token → 调用 → 401 重试 → 裁剪）
# ==================================================================
def execute_query(ctx, endpoint, params, fields, labels,
                  total_key="total", rows_key="rows"):
    """
    通用查询编排。新增业务只需组合 endpoint / params / fields / labels。
    params 中的值若为可调用对象，将在执行时以 account_id 为参数求值
    （用于注入 LoginAccountId 等动态值，防止外部伪造）。
    """
    base_url, mobile, password = read_credentials(ctx)
    if not get_cached_token(base_url, mobile):
        # 预热登录（在锁内完成，避免并发重复登录）
        get_token(base_url, mobile, password)

    def do(token, account_id):
        p = {}
        for k, v in params.items():
            p[k] = v(account_id) if callable(v) else v
        data = erp_post(base_url, token, endpoint, p)
        result = project_rows(data, fields, labels, total_key, rows_key)
        result["page"] = p.get("page", 1)
        result["pageSize"] = p.get("rows", 50)
        return result

    token, account_id = get_token(base_url, mobile, password)
    try:
        return do(token, account_id)
    except TokenExpired:
        clear_cached_token(base_url, mobile)
        token, account_id = get_token(base_url, mobile, password)
        return do(token, account_id)


def as_tool_result(fn):
    """把业务函数包成 MCP 工具返回值：ErpError → 结构化错误。"""
    try:
        return fn()
    except ErpError as e:
        return {"error": str(e), "isError": True}


# ==================================================================
# 业务配置：客户查询（原生工具，保留旧 query() 兼容测试脚本）
# ==================================================================
CUSTOMER_ENDPOINT = "/EmployeeApi/Customer/GetListPage"
CUSTOMER_FIELDS = [
    "CustomerId", "FullName", "Mobile", "ProjectName",
    "BuildingName", "SourceName", "StageName",
    "CustomerStageId", "CustomerVisitStatusName",
]
CUSTOMER_LABELS = {
    "CustomerId": "客户ID", "FullName": "姓名", "Mobile": "电话",
    "ProjectName": "项目", "BuildingName": "楼盘", "SourceName": "来源",
    "StageName": "阶段", "CustomerStageId": "阶段ID", "CustomerVisitStatusName": "跟进状态",
}


def query(base_url, token, account_id, keyword="", stage=None,
          date_type=0, start_time="", end_time="", date_search_filter=0,
          page=1, rows=50):
    """[兼容] 旧签名客户查询，内部委托通用层。"""
    if not account_id:
        raise ErpError("未能获取登录账号 ID，出于安全考虑拒绝查询")
    params = {
        "page": page, "rows": rows, "SearchType": 2,
        "LoginAccountId": account_id, "LoginAccountType": 1,
        "Keyword": keyword or "", "DateType": date_type,
        "StartTime": start_time, "EndTime": end_time,
        "DateSearchFilter": date_search_filter, "OrderBy": "",
    }
    if stage:
        params["CustomerStageIdList"] = stage
    data = erp_post(base_url, token, CUSTOMER_ENDPOINT, params)
    result = project_rows(data, CUSTOMER_FIELDS, CUSTOMER_LABELS)
    result["page"] = page
    result["pageSize"] = rows
    return result


# ==================================================================
# MCP Apps 扩展（io.modelcontextprotocol/ui, spec 2026-01-26）
# ------------------------------------------------------------------
# 看板以 ui:// 资源暴露（text/html;profile=mcp-app），Widget 运行在异源沙箱
# iframe 中，通过 callServerTool 反向调用 query_new_customers 刷新数据。
# 不支持 Apps 的客户端仍可用 query_* 文本工具，自动优雅降级。
# ==================================================================
WIDGET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "widgets")
DASHBOARD_HTML_FILE = os.path.join(WIDGET_DIR, "new_customers.html")
# 兼容两种布局：优先 widgets/ 子目录，找不到时回退到脚本同目录（网页上传常把文件放根目录）
if not os.path.isfile(DASHBOARD_HTML_FILE):
    _root_html = os.path.join(os.path.dirname(os.path.abspath(__file__)), "new_customers.html")
    if os.path.isfile(_root_html):
        DASHBOARD_HTML_FILE = _root_html
DASHBOARD_URI = "ui://erp-dashboard/new-customers"

apps = Apps()

# 看板所需字段：日期/提供者/来源/客户名/项目
DASHBOARD_FIELDS = [
    "CustomerId", "AddTime", "ProviderName", "SourceName", "FullName", "ProjectName",
]
DASHBOARD_LABELS = {
    "AddTime": "新增日期", "ProviderName": "提供者", "SourceName": "客户来源",
    "FullName": "客户", "ProjectName": "项目",
}

# ==================================================================
# 新增客户看板数据工具（供 Widget 反向调用刷新）
# 返回字段与看板 DATA 一致：d=AddTime前10位 / p=ProviderName /
# s=SourceName / n=FullName / proj=ProjectName。数据范围由 ERP 服务端权限控制。
# ==================================================================
def _build_new_customer_rows(ctx, page, rows):
    params = {
        "page": page, "rows": rows, "SearchType": 2,
        "LoginAccountId": lambda aid: aid, "LoginAccountType": 1,
        "Keyword": "", "DateType": 0, "StartTime": "", "EndTime": "",
        "DateSearchFilter": 1,  # 按录入时间口径（与看板一致）
        "OrderBy": "",
    }
    data = execute_query(ctx, CUSTOMER_ENDPOINT, params,
                         DASHBOARD_FIELDS, DASHBOARD_LABELS)
    out = []
    for r in data.get("rows", []):
        add = str(r.get("AddTime") or "")[:10]
        if not re.match(r"\d{4}-\d{2}-\d{2}", add):
            continue
        out.append({
            "d": add,
            "p": str(r.get("ProviderName") or "未知").strip() or "未知",
            "s": str(r.get("SourceName") or "未知").strip() or "未知",
            "n": str(r.get("FullName") or ""),
            "proj": str(r.get("ProjectName") or ""),
        })
    from datetime import datetime, timezone, timedelta
    now = datetime.now(timezone(timedelta(hours=8)))
    base_url, mobile, _ = read_credentials(ctx)
    return {
        "rows": out,
        "total": data.get("total", len(out)),
        "today": now.strftime("%Y-%m-%d"),
        "fetched_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "account_label": get_account_label(base_url, mobile),
    }


# ---------- UI-bound 工具：触发宿主渲染看板 ----------
# 用 apps.tool 注册，SDK 自动写入 _meta.ui.resourceUri，宿主据此渲染 iframe。
@apps.tool(resource_uri=DASHBOARD_URI,
           name="dashboard_new_customers",
           description="以可交互看板展示新增客户多维统计（来源/提供者/趋势/明细），支持点击刷新从 ERP 重新取数")
def dashboard_new_customers(ctx: Context, page: int = 1, rows: int = 5000):
    """返回看板首屏数据；Widget 内刷新按钮会再调用 query_new_customers。"""
    def build():
        result = _build_new_customer_rows(ctx, page, rows)
        # 不支持 Apps 的客户端拿到的是纯文本 JSON，自动降级
        return result
    return as_tool_result(build)


def _load_dashboard_html():
    """读取看板 HTML；找不到时给出明确错误而不是静默失败。"""
    try:
        with open(DASHBOARD_HTML_FILE, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ("<!doctype html><html><body style='font-family:sans-serif;padding:24px'>"
                "<h3>看板资源未找到</h3><p>请在部署包中保留 "
                "<code>widgets/new_customers.html</code> 文件。</p></body></html>")


apps.add_html_resource(
    DASHBOARD_URI,
    _load_dashboard_html(),
    name="新增客户多维统计看板",
    title="新增客户多维统计看板（可刷新）",
    description="点击刷新通过 callServerTool 从 ERP 重新拉取新增客户数据",
    prefers_border=True,
)


# ---------- MCP Server ----------
mcp = MCPServer(
    name="xdd-erp-customer",
    title="小叮当ERP查询",
    description="用你自己的 ERP 账号查询客户及业务数据",
    version="1.2.0",
    extensions=[apps],
)


# ==================================================================
# 业务配置：客户项目收款查询（汇总 + 按收款类型明细）
# 实测接口：/EmployeeApi/Finance/GetCustomerFinanceModel（汇总，dict）
#           /EmployeeApi/CustomerCollectionPlanItem/GetListToPlan（明细，list）
# ==================================================================
RECEIVABLE_MODEL_ENDPOINT = "/EmployeeApi/Finance/GetCustomerFinanceModel"
RECEIVABLE_PLAN_ENDPOINT = "/EmployeeApi/CustomerCollectionPlanItem/GetListToPlan"
RECEIVABLE_SUMMARY_FIELDS = [
    "SignAmount", "ReceiptAmount", "ReceivableAmount", "PaymentAmount",
    "SurplusAmount", "CostAmount", "EstimatedProfit",
]
RECEIVABLE_SUMMARY_LABELS = {
    "SignAmount": "签单金额", "ReceiptAmount": "已收金额",
    "ReceivableAmount": "应收余额", "PaymentAmount": "已付金额",
    "SurplusAmount": "现款余额", "CostAmount": "成本金额",
    "EstimatedProfit": "预估利润",
}
RECEIVABLE_PLAN_FIELDS = [
    "BusinessTypeName", "PlanReceiptAmount", "ReceiptAmount", "PlanSurplusAmount",
]
RECEIVABLE_PLAN_LABELS = {
    "BusinessTypeName": "收款类型", "PlanReceiptAmount": "计划收款",
    "ReceiptAmount": "已收金额", "PlanSurplusAmount": "待收金额",
}


def execute_raw(ctx, endpoint, params):
    """通用裸调用：读凭证 → 取 token → POST（含 401 重试）→ 返回原始解析结果。"""
    base_url, mobile, password = read_credentials(ctx)

    def do(token):
        return erp_post(base_url, token, endpoint, params)

    token, _ = get_token(base_url, mobile, password)
    try:
        return do(token)
    except TokenExpired:
        clear_cached_token(base_url, mobile)
        token, _ = get_token(base_url, mobile, password)
        return do(token)


@mcp.tool(name="query_receivables", description="查询某个客户的项目收款金额：汇总(签单/已收/应收/成本/利润)与按收款类型明细")
def query_receivables(ctx: Context, customer_id: int):
    """查询指定客户的项目收款金额。数据范围由 ERP 服务端按账号权限控制。"""
    def build():
        if not customer_id:
            return {"error": "请提供客户 ID（可先用 query_customers 查询获得）", "isError": True}
        # 汇总：ERP 返回 dict
        model_raw = execute_raw(ctx, RECEIVABLE_MODEL_ENDPOINT, {"CustomerId": customer_id})
        summary_data = model_raw.get("Data") or {}
        summary = {k: summary_data.get(k) for k in RECEIVABLE_SUMMARY_FIELDS if k in summary_data}
        # 明细：ERP 返回 list
        plan_raw = execute_raw(ctx, RECEIVABLE_PLAN_ENDPOINT, {"CustomerId": customer_id})
        plan_rows = []
        if isinstance(plan_raw, list):
            plan_rows = [{k: r.get(k) for k in RECEIVABLE_PLAN_FIELDS if k in r} for r in plan_raw]
        return {
            "customer_id": customer_id,
            "summary": summary,
            "summary_labels": RECEIVABLE_SUMMARY_LABELS,
            "plan": plan_rows,
            "plan_labels": RECEIVABLE_PLAN_LABELS,
        }
    return as_tool_result(build)


@mcp.tool(name="query_customers", description="按关键字、客户阶段、日期筛选查询 ERP 客户列表")
def query_customers(
    ctx: Context,
    keyword: str = "",
    stage: int | None = None,
    date_type: int = 0,
    start_time: str = "",
    end_time: str = "",
    date_search_filter: int = 0,
    page: int = 1,
    rows: int = 50,
):
    """查询当前用户 ERP 租户内的客户。数据范围由 ERP 服务端按账号权限返回。"""
    def build():
        params = {
            "page": page, "rows": rows, "SearchType": 2,
            "LoginAccountId": lambda aid: aid, "LoginAccountType": 1,
            "Keyword": keyword or "", "DateType": date_type,
            "StartTime": start_time, "EndTime": end_time,
            "DateSearchFilter": date_search_filter, "OrderBy": "",
        }
        if stage:
            params["CustomerStageIdList"] = stage
        return execute_query(ctx, CUSTOMER_ENDPOINT, params,
                             CUSTOMER_FIELDS, CUSTOMER_LABELS)
    return as_tool_result(build)


@mcp.tool(name="query_new_customers",
          description="查询新增客户明细（含录入日期/提供者/来源/项目），供看板刷新。行数较多，建议一次性取全。")
def query_new_customers(ctx: Context, page: int = 1, rows: int = 5000):
    """返回看板可直接渲染的新增客户结构。"""
    def build():
        return _build_new_customer_rows(ctx, page, rows)
    return as_tool_result(build)


# ==================================================================
# 字段探测工具：确认"转保内工程时间"与收款字段的真实映射
# ------------------------------------------------------------------
# 用途：一次性拉客户原始行（不裁剪字段），列出所有含 Time/Date 字段
#       的非空取值样例，并列出施工阶段字段与财务金额字段。
#       用于确定以哪个时间字段作为"转保内工程时间"主维度。
# 只返回统计信息与脱敏样例，不落盘原始客户资料。
# ==================================================================
def _is_meaningful_time(v):
    """过滤 1900-01-01 等占位时间，保留有业务意义的时间值。"""
    s = str(v or "").strip()
    if not s or s in ("--", "0000-00-00 00:00:00"):
        return False
    if s.startswith("1900-01-01"):
        return False
    return bool(re.match(r"\d{4}-\d{2}-\d{2}", s))


@mcp.tool(name="probe_project_fields",
          description="探测客户原始字段，找出'转保内工程时间'对应的真实时间字段，并列出施工阶段与收款金额字段。用于建模项目收款看板前的字段确认。")
def probe_project_fields(ctx: Context, keyword: str = "", customer_id: int = 0):
    def build():
        base_url, mobile, password = read_credentials(ctx)
        # 拉客户原始行（不裁剪字段）
        params = {
            "page": 1, "rows": 200, "SearchType": 2,
            "LoginAccountId": lambda aid: aid, "LoginAccountType": 1,
            "Keyword": keyword or "", "DateType": 0, "StartTime": "", "EndTime": "",
            "DateSearchFilter": 0, "OrderBy": "",
        }
        base_url2, mobile2, password2 = read_credentials(ctx)
        # execute_query 会裁剪字段，这里直接裸调用拿原始行
        token, aid = get_token(base_url2, mobile2, password2)
        p = {}
        for k, v in params.items():
            p[k] = v(aid) if callable(v) else v
        raw = erp_post(base_url2, token, CUSTOMER_ENDPOINT, p)
        rows = raw.get("rows") or []

        # 锁定目标客户：指定 ID 则本地匹配，否则取关键字首条/首条
        target = None
        if customer_id:
            for r in rows:
                if r.get("CustomerId") == customer_id:
                    target = r
                    break
        if target is None:
            target = rows[0] if rows else None
        if target is None:
            return {"error": "未找到客户，请调整 keyword 或 customer_id", "isError": True}

        # 列出所有时间类字段的有意义取值
        time_fields = {}
        for k, v in target.items():
            if "time" in k.lower() or "date" in k.lower():
                time_fields[k] = v if _is_meaningful_time(v) else ""

        # 施工阶段相关字段
        stage_fields = {}
        for k in ("ProjectStageId", "ProjectStageName", "EngineeringPhaseId",
                  "EngineeringPhaseName", "WarrantyTime", "HandoverTime"):
            if k in target:
                stage_fields[k] = target.get(k)

        # 财务原始字段（金额类）
        cid = target.get("CustomerId")
        finance_fields = {}
        if cid:
            try:
                fin = execute_raw(ctx, RECEIVABLE_MODEL_ENDPOINT, {"CustomerId": cid})
                d = fin.get("Data") or fin if isinstance(fin, dict) else {}
                if isinstance(d, dict):
                    for k, v in d.items():
                        kl = k.lower()
                        if any(t in kl for t in ("amount", "money", "sum", "total", "receipt", "sign", "pay")):
                            finance_fields[k] = v
            except Exception as e:
                finance_fields = {"error": str(e)}

        # 该客户标识（脱敏）
        mob = str(target.get("Mobile") or "")
        masked = mob[:3] + "****" + mob[-4:] if len(mob) >= 7 else ""
        return {
            "target": {"CustomerId": cid, "FullName": target.get("FullName"),
                       "ProjectName": target.get("ProjectName"), "MobileMasked": masked},
            "time_fields": time_fields,
            "stage_fields": stage_fields,
            "finance_amount_fields": finance_fields,
            "hint": "请从 time_fields 中找出表示'转入保内工程'的时间字段（非空值）；"
                    "确认后即可据此建立以该时间为维度的项目收款看板。",
            "account_label": get_account_label(base_url, mobile),
        }
    return as_tool_result(build)


def _health_endpoint(request):
    return PlainTextResponse("ok")


def build_asgi_app():
    """构造 ASGI app：/mcp 为 MCP 端点，/health 供云平台健康检查（Render 等）。"""
    app = mcp.streamable_http_app()
    # Render/云平台默认探测根路径或 /health，返回 200 避免误判启动失败
    app.router.routes.insert(0, Route("/health", _health_endpoint, methods=["GET"]))
    app.router.routes.insert(1, Route("/", _health_endpoint, methods=["GET"]))
    return app


if __name__ == "__main__":
    import uvicorn
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(build_asgi_app(), host=host, port=port)
