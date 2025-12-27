from fastapi import Depends, HTTPException, status
from app.auth import get_current_user
from app.rbac import ROLE_PERMISSIONS

def require_permission(permission: str):
    def checker(user: dict = Depends(get_current_user)):
        role = user.get("role")

        if role not in ROLE_PERMISSIONS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unknown role"
            )

        permissions = ROLE_PERMISSIONS[role]

        if permission not in permissions and "admin_all" not in permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Permission denied"
            )

        return True

    return checker
