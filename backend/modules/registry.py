from backend.modules.base import BaseModule

from backend.modules.security_headers import (
    SecurityHeadersModule
)
from backend.modules.browser_security import (
    BrowserSecurityModule
)
from backend.modules.cookie_security import (
    CookieSecurityModule
)
from backend.modules.information_disclosure import (
    InformationDisclosureModule
)
from backend.modules.transport_security import (
    TransportSecurityModule
)
from backend.modules.form_security import (
    FormSecurityModule
)


class ModuleRegistry:

    MODULES = (
        SecurityHeadersModule,
        BrowserSecurityModule,
        CookieSecurityModule,
        InformationDisclosureModule,
        TransportSecurityModule,
        FormSecurityModule
    )

    @classmethod
    def get_modules(cls) -> list[BaseModule]:

        return [
            module()
            for module in cls.MODULES
        ]

    @classmethod
    def get_module(cls, name: str) -> BaseModule | None:

        for module in cls.get_modules():

            if module.name == name:
                return module

        return None

    @classmethod
    def list_modules(cls) -> list[dict]:

        return [
            module.metadata()
            for module in cls.get_modules()
        ]