import json
import os
import time

from datadog_api_client import ApiClient, Configuration
from datadog_api_client.v1.api.metrics_api import MetricsApi
from datadog_api_client.v1.api.monitors_api import MonitorsApi
from datadog_api_client.v1.api.dashboards_api import DashboardsApi
from datadog_api_client.v2.api.logs_api import LogsApi
from datadog_api_client.v2.model.logs_list_request import LogsListRequest
from datadog_api_client.v2.model.logs_list_request_page import LogsListRequestPage
from datadog_api_client.v2.model.logs_query_filter import LogsQueryFilter
from datadog_api_client.v2.model.logs_sort import LogsSort
from datadog_api_client.v2.api.security_monitoring_api import SecurityMonitoringApi
from datadog_api_client.v2.api.csm_threats_api import CSMThreatsApi
from datadog_api_client.v2.model.security_monitoring_signal_list_request import SecurityMonitoringSignalListRequest
from datadog_api_client.v2.model.security_monitoring_signal_list_request_filter import SecurityMonitoringSignalListRequestFilter
from datadog_api_client.v2.model.security_monitoring_signal_list_request_page import SecurityMonitoringSignalListRequestPage
from datadog_api_client.v2.model.security_monitoring_signals_sort import SecurityMonitoringSignalsSort
from datadog_api_client.v2.api.usage_metering_api import UsageMeteringApi as UsageMeteringApiV2
from datadog_api_client.v1.api.usage_metering_api import UsageMeteringApi as UsageMeteringApiV1
from mcp.server.fastmcp import FastMCP

mcp = FastMCP(name="datadog")

configuration = Configuration()
if os.environ.get("DD_SITE"):
    configuration.server_variables["site"] = os.environ["DD_SITE"]


# ---------------------------------------------------------------------------
# Metrics (v1 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def query_metrics(query: str, from_hours_ago: int = 1) -> str:
    """Query Datadog metric timeseries data.

    Args:
        query: Datadog metrics query string (e.g. 'avg:system.cpu.user{*}')
        from_hours_ago: How many hours back to query (default: 1)
    """
    try:
        now = int(time.time())
        start = now - from_hours_ago * 3600
        with ApiClient(configuration) as api_client:
            api = MetricsApi(api_client)
            response = api.query_metrics(_from=start, to=now, query=query)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def list_active_metrics(from_hours_ago: int = 1) -> str:
    """List active Datadog metric names.

    Args:
        from_hours_ago: How many hours back to look for active metrics (default: 1)
    """
    try:
        now = int(time.time())
        start = now - from_hours_ago * 3600
        with ApiClient(configuration) as api_client:
            api = MetricsApi(api_client)
            response = api.list_active_metrics(_from=start)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Logs (v2 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def search_logs(
    query: str,
    from_time: str = "now-1h",
    to_time: str = "now",
    limit: int = 25,
) -> str:
    """Search Datadog logs.

    Args:
        query: Log search query (e.g. 'service:my-service status:error')
        from_time: Start of time range (default: 'now-1h')
        to_time: End of time range (default: 'now')
        limit: Maximum number of log entries to return (default: 25)
    """
    try:
        body = LogsListRequest(
            filter=LogsQueryFilter(
                query=query,
                _from=from_time,
                to=to_time,
            ),
            sort=LogsSort.TIMESTAMP_DESCENDING,
            page=LogsListRequestPage(limit=limit),
        )
        with ApiClient(configuration) as api_client:
            api = LogsApi(api_client)
            response = api.list_logs(body=body)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Security Monitoring / Workload Protection (v2 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def search_security_signals(
    query: str,
    from_time: str = "now-1h",
    to_time: str = "now",
    limit: int = 25,
) -> str:
    """Search Datadog Security Monitoring signals (including CWS / Workload Protection agent events).

    Args:
        query: Security signal search query (e.g. 'source:runtime-security-agent', 'status:high', 'host:my-host')
        from_time: Start of time range as ISO-8601 or relative (e.g. '2026-03-09T00:00:00Z' or 'now-24h'). Default: 'now-1h'
        to_time: End of time range as ISO-8601 or relative (e.g. '2026-03-11T00:00:00Z' or 'now'). Default: 'now'
        limit: Maximum number of signals to return (default: 25, max: 1000)
    """
    try:
        from datetime import datetime, timezone, timedelta
        import re

        def parse_time(t: str) -> datetime:
            if t.startswith("now"):
                now = datetime.now(timezone.utc)
                if t == "now":
                    return now
                m = re.match(r"now-(\d+)([smhd])", t)
                if m:
                    val, unit = int(m.group(1)), m.group(2)
                    delta = {"s": timedelta(seconds=val), "m": timedelta(minutes=val),
                             "h": timedelta(hours=val), "d": timedelta(days=val)}[unit]
                    return now - delta
            return datetime.fromisoformat(t.replace("Z", "+00:00"))

        body = SecurityMonitoringSignalListRequest(
            filter=SecurityMonitoringSignalListRequestFilter(
                query=query,
                _from=parse_time(from_time),
                to=parse_time(to_time),
            ),
            sort=SecurityMonitoringSignalsSort.TIMESTAMP_DESCENDING,
            page=SecurityMonitoringSignalListRequestPage(limit=limit),
        )
        with ApiClient(configuration) as api_client:
            api = SecurityMonitoringApi(api_client)
            response = api.search_security_monitoring_signals(body=body)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# CSM Threats / Workload Protection Rules & Policies (v2 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def list_workload_protection_policies() -> str:
    """List all Datadog Workload Protection (CSM Threats) policies."""
    try:
        with ApiClient(configuration) as api_client:
            api = CSMThreatsApi(api_client)
            response = api.list_csm_threats_agent_policies()
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def list_workload_protection_rules(policy_id: str = None) -> str:
    """List all Datadog Workload Protection (CWS) agent rules.

    Args:
        policy_id: Optional policy ID to filter rules by a specific policy
    """
    try:
        kwargs = {}
        if policy_id:
            kwargs["policy_id"] = policy_id
        with ApiClient(configuration) as api_client:
            api = CSMThreatsApi(api_client)
            response = api.list_csm_threats_agent_rules(**kwargs)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_workload_protection_rule(rule_id: str) -> str:
    """Get details for a specific Workload Protection agent rule.

    Args:
        rule_id: The ID of the agent rule
    """
    try:
        with ApiClient(configuration) as api_client:
            api = CSMThreatsApi(api_client)
            response = api.get_csm_threats_agent_rule(agent_rule_id=rule_id)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Monitors (v1 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def list_monitors(tags: str = None) -> str:
    """List all Datadog monitors, optionally filtered by tag.

    Args:
        tags: Comma-separated list of tags to filter by (e.g. 'env:prod,team:backend')
    """
    try:
        kwargs = {}
        if tags:
            kwargs["monitor_tags"] = tags
        with ApiClient(configuration) as api_client:
            api = MonitorsApi(api_client)
            response = api.list_monitors(**kwargs)
        result = [m.to_dict() for m in response]
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def create_monitor(
    name: str,
    monitor_type: str,
    query: str,
    message: str,
    tags: str = None,
    priority: int = None,
    warning_threshold: float = None,
    critical_threshold: float = None,
    evaluation_delay: int = None,
    renotify_interval: int = 0,
    notify_no_data: bool = False,
    include_tags: bool = False,
) -> str:
    """Create a new Datadog monitor.

    Args:
        name: Monitor name (e.g. '[P3] My Alert')
        monitor_type: Monitor type (e.g. 'query alert', 'metric alert', 'service check', 'log alert')
        query: Monitor query string (e.g. 'avg(last_5m):avg:system.cpu.user{*} > 90')
        message: Alert message body with markdown, investigation steps, and notification handles (e.g. '@slack-channel')
        tags: Comma-separated tags (e.g. 'team:sre,env:production')
        priority: Monitor priority (1-5, where 1 is highest)
        warning_threshold: Warning threshold value
        critical_threshold: Critical threshold value (must match the threshold in query)
        evaluation_delay: Evaluation delay in seconds (e.g. 900 for AWS metrics)
        renotify_interval: Re-notification interval in minutes (0 to disable)
        notify_no_data: Whether to notify when data is missing
        include_tags: Whether to include triggering tags in notification title
    """
    try:
        from datadog_api_client.v1.model.monitor import Monitor
        from datadog_api_client.v1.model.monitor_type import MonitorType
        from datadog_api_client.v1.model.monitor_options import MonitorOptions
        from datadog_api_client.v1.model.monitor_thresholds import MonitorThresholds

        thresholds = {}
        if critical_threshold is not None:
            thresholds["critical"] = critical_threshold
        if warning_threshold is not None:
            thresholds["warning"] = warning_threshold

        options_kwargs = {
            "notify_no_data": notify_no_data,
            "renotify_interval": renotify_interval,
            "include_tags": include_tags,
            "require_full_window": False,
            "notify_audit": False,
            "new_host_delay": 300,
        }
        if thresholds:
            options_kwargs["thresholds"] = MonitorThresholds(**thresholds)
        if evaluation_delay is not None:
            options_kwargs["evaluation_delay"] = evaluation_delay

        monitor_kwargs = {
            "name": name,
            "type": MonitorType(monitor_type),
            "query": query,
            "message": message,
            "options": MonitorOptions(**options_kwargs),
        }
        if tags:
            monitor_kwargs["tags"] = [t.strip() for t in tags.split(",")]
        if priority is not None:
            monitor_kwargs["priority"] = priority

        body = Monitor(**monitor_kwargs)

        with ApiClient(configuration) as api_client:
            api = MonitorsApi(api_client)
            response = api.create_monitor(body=body)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_monitor(monitor_id: int) -> str:
    """Get details for a specific Datadog monitor.

    Args:
        monitor_id: The numeric ID of the monitor
    """
    try:
        with ApiClient(configuration) as api_client:
            api = MonitorsApi(api_client)
            response = api.get_monitor(monitor_id=monitor_id)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def mute_monitor(monitor_id: int, scope: str = None) -> str:
    """Mute a Datadog monitor.

    Args:
        monitor_id: The numeric ID of the monitor to mute
        scope: Optional scope to mute (e.g. 'host:my-host'). Mutes all scopes if omitted.
    """
    try:
        from datadog_api_client.v1.model.monitor_mute_settings import MonitorMuteSettings

        kwargs = {}
        if scope:
            kwargs["body"] = MonitorMuteSettings(scope=scope)
        with ApiClient(configuration) as api_client:
            api = MonitorsApi(api_client)
            response = api.mute_monitor(monitor_id=monitor_id, **kwargs)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def unmute_monitor(monitor_id: int, scope: str = None) -> str:
    """Unmute a Datadog monitor.

    Args:
        monitor_id: The numeric ID of the monitor to unmute
        scope: Optional scope to unmute (e.g. 'host:my-host'). Unmutes all scopes if omitted.
    """
    try:
        kwargs = {}
        if scope:
            kwargs["scope"] = scope
        with ApiClient(configuration) as api_client:
            api = MonitorsApi(api_client)
            api.unmute_monitor(monitor_id=monitor_id, **kwargs)
        return json.dumps({"status": "ok", "monitor_id": monitor_id}, indent=2)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Dashboards (v1 API)
# ---------------------------------------------------------------------------

@mcp.tool()
def list_dashboards() -> str:
    """List all Datadog dashboards."""
    try:
        with ApiClient(configuration) as api_client:
            api = DashboardsApi(api_client)
            response = api.list_dashboards()
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_dashboard(dashboard_id: str) -> str:
    """Get details for a specific Datadog dashboard.

    Args:
        dashboard_id: The string ID of the dashboard (e.g. 'abc-123-def')
    """
    try:
        with ApiClient(configuration) as api_client:
            api = DashboardsApi(api_client)
            response = api.get_dashboard(dashboard_id=dashboard_id)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Usage & Billing (v1 + v2 APIs)
# ---------------------------------------------------------------------------

@mcp.tool()
def get_monthly_cost(start_month: str, end_month: str = None) -> str:
    """Get historical monthly Datadog costs broken down by product.

    Args:
        start_month: Start month in YYYY-MM format (e.g. '2026-01')
        end_month: Optional end month in YYYY-MM format. Defaults to start_month (single month).
    """
    try:
        from datetime import datetime, timezone
        start_dt = datetime.strptime(start_month, "%Y-%m").replace(tzinfo=timezone.utc)
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            kwargs = {"start_month": start_dt}
            if end_month:
                end_dt = datetime.strptime(end_month, "%Y-%m").replace(tzinfo=timezone.utc)
                kwargs["end_month"] = end_dt
            response = api.get_historical_cost_by_org(**kwargs)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_estimated_cost() -> str:
    """Get estimated Datadog cost for the current month (MTD)."""
    try:
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            response = api.get_estimated_cost_by_org()
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_projected_cost() -> str:
    """Get projected total Datadog cost for the current month."""
    try:
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            response = api.get_projected_cost()
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_billing_summary(month: str) -> str:
    """Get Datadog billable usage summary for a given month.

    Returns usage counts and costs for all products (hosts, logs, SIEM, CSPM, CWS, etc.).

    Args:
        month: Month in YYYY-MM format (e.g. '2026-02')
    """
    try:
        from datetime import datetime, timezone
        dt = datetime.strptime(month, "%Y-%m").replace(tzinfo=timezone.utc)
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV1(api_client)
            response = api.get_usage_billable_summary(month=dt)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_monthly_cost_attribution(start_month: str, fields: str, end_month: str = None) -> str:
    """Get monthly cost attribution broken down by tags (e.g. by team, env, service).

    Args:
        start_month: Start month in YYYY-MM format (e.g. '2026-01')
        fields: Comma-separated product fields (e.g. 'infra_host_total_cost,logs_indexed_15day_total_cost,siem_total_cost,cspm_total_cost,cws_total_cost')
        end_month: Optional end month in YYYY-MM format
    """
    try:
        from datetime import datetime, timezone
        start_dt = datetime.strptime(start_month, "%Y-%m").replace(tzinfo=timezone.utc)
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            kwargs = {"start_month": start_dt, "fields": fields}
            if end_month:
                end_dt = datetime.strptime(end_month, "%Y-%m").replace(tzinfo=timezone.utc)
                kwargs["end_month"] = end_dt
            response = api.get_monthly_cost_attribution(**kwargs)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_hourly_usage(start_hr: str, product_family: str, end_hr: str = None) -> str:
    """Get hourly usage data for a specific Datadog product family.

    Args:
        start_hr: Start time in ISO-8601 format (e.g. '2026-02-01T00:00:00Z')
        product_family: Product family to query. Options: 'infra_hosts', 'logs', 'indexed_logs',
            'siem', 'cspm', 'cws', 'apm_hosts', 'dbm_hosts', 'synthetics_browser',
            'synthetics_api', 'fargate', 'rum', 'serverless', 'network_hosts', 'timeseries'
        end_hr: Optional end time in ISO-8601 format
    """
    try:
        from datetime import datetime, timezone
        start_dt = datetime.fromisoformat(start_hr.replace("Z", "+00:00"))
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            kwargs = {"filter_timestamp_start": start_dt, "filter_product_families": product_family}
            if end_hr:
                end_dt = datetime.fromisoformat(end_hr.replace("Z", "+00:00"))
                kwargs["filter_timestamp_end"] = end_dt
            response = api.get_hourly_usage(**kwargs)
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_usage_security(start_month: str, end_month: str = None) -> str:
    """Get security-specific usage for SIEM, CSPM, CWS, and ASM.

    Combines data from multiple Datadog security usage endpoints into a single response.

    Args:
        start_month: Start month in YYYY-MM format (e.g. '2026-01')
        end_month: Optional end month in YYYY-MM format
    """
    try:
        from datetime import datetime, timezone
        start_dt = datetime.strptime(start_month, "%Y-%m").replace(tzinfo=timezone.utc)
        end_dt = None
        if end_month:
            end_dt = datetime.strptime(end_month, "%Y-%m").replace(tzinfo=timezone.utc)

        result = {}
        with ApiClient(configuration) as api_client:
            v1 = UsageMeteringApiV1(api_client)
            v2 = UsageMeteringApiV2(api_client)

            # CSPM usage
            try:
                resp = v1.get_usage_cloud_security_posture_management(start_hr=start_dt, **({"end_hr": end_dt} if end_dt else {}))
                result["cspm"] = resp.to_dict()
            except Exception as e:
                result["cspm"] = {"error": str(e)}

            # CWS usage
            try:
                resp = v1.get_usage_cws(start_hr=start_dt, **({"end_hr": end_dt} if end_dt else {}))
                result["cws"] = resp.to_dict()
            except Exception as e:
                result["cws"] = {"error": str(e)}

            # SDS usage
            try:
                resp = v1.get_usage_sds(start_hr=start_dt, **({"end_hr": end_dt} if end_dt else {}))
                result["sds"] = resp.to_dict()
            except Exception as e:
                result["sds"] = {"error": str(e)}

            # ASM usage
            try:
                resp = v2.get_usage_application_security_monitoring(start_hr=start_dt, **({"end_hr": end_dt} if end_dt else {}))
                result["asm"] = resp.to_dict()
            except Exception as e:
                result["asm"] = {"error": str(e)}

        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


@mcp.tool()
def get_active_billing_dimensions() -> str:
    """Get all active billing dimensions for the Datadog organization.

    Returns the list of product categories and their billing metrics that are currently active.
    """
    try:
        with ApiClient(configuration) as api_client:
            api = UsageMeteringApiV2(api_client)
            response = api.get_active_billing_dimensions()
        return json.dumps(response.to_dict(), indent=2, default=str)
    except Exception as e:
        raise Exception(str(e))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mcp.run()
