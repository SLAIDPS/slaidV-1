# central/parsers/__init__.py
from central.parsers.base_parser import BaseParser, LogEvent
from central.parsers.auth_parser import AuthParser
from central.parsers.os_parser import OSParser
from central.parsers.app_parser import AppParser
from central.parsers.database_parser import DatabaseParser
from central.parsers.web_parser import WebParser

PARSERS = {
    "auth": AuthParser(),
    "os": OSParser(),
    "app": AppParser(),
    "database": DatabaseParser(),
    "web": WebParser(),
}

__all__ = ["BaseParser", "LogEvent", "PARSERS",
           "AuthParser", "OSParser", "AppParser", "DatabaseParser", "WebParser"]