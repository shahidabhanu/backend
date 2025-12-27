PERMISSIONS = {
    "search": "search",
    "view_finance": "view_finance",
    "admin_all": "admin_all"
}

ROLE_PERMISSIONS = {
    "intern": ["search"],
    "finance": ["search", "view_finance"],
    "admin": ["admin_all"]
}
