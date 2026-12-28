
from fastapi import Depends, HTTPException, status


def require_role(*allowed_roles, current_user_dependency):

    def role_checker(
        current_user=Depends(current_user_dependency)
    ):
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action"
            )

        return current_user

    return role_checker
