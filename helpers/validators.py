import shutil
from urllib.parse import urlparse

def is_tool_installed(name: str) -> bool:
    """Check whether a command-line tool exists in the system PATH."""
    return shutil.which(name) is not None

def extract_pure_host(user_input: str) -> str:
    """
    Cleans up user input. 
    If they give 'https://example.com/paths?query=1', returns 'example.com'.
    If they give 'example.com', returns 'example.com'.
    """
    user_input = user_input.strip()
    if "://" not in user_input:
        # Trick urlparse into parsing host strings without schemes safely
        user_input = f"http://{user_input}"
    
    parsed = urlparse(user_input)
    # Strip port number if user types something like localhost:8000
    host = parsed.hostname if parsed.hostname else parsed.path
    return host


