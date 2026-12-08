"""SQL-фрагменты видимости: скрытие строк, чей IP принадлежит скрытому хосту.

Единый канон для всех чтений. alias — алиас таблицы в запросе,
ip_col — имя IP-колонки (ip / host_ip / pillaged_from_ip).
"""


def hidden_ip_condition(alias: str, ip_col: str) -> str:
    return (
        "NOT EXISTS (SELECT 1 FROM hosts hx"
        f" WHERE hx.workspace_id = {alias}.workspace_id"
        f" AND hx.ip = {alias}.{ip_col}"
        " AND COALESCE(hx.ip,'') <> '' AND hx.hidden = 1)"
    )


def hidden_custom_filter(alias: str) -> str:
    return hidden_ip_condition(alias, "ip")


def hidden_dpapi_filter(alias: str) -> str:
    return hidden_ip_condition(alias, "host_ip")


def masked_pillaged_ip(alias: str, ip_col: str = "pillaged_from_ip") -> str:
    return (
        "CASE WHEN EXISTS (SELECT 1 FROM hosts hx"
        f" WHERE hx.workspace_id = {alias}.workspace_id"
        f" AND hx.ip = {alias}.{ip_col}"
        " AND COALESCE(hx.ip,'') <> '' AND hx.hidden = 1)"
        f" THEN NULL ELSE {alias}.{ip_col} END"
    )
