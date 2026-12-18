"""Template for site-specific settings. Copy to config_local.py, which git ignores.

Any setting from config.py can be overridden here.
"""

# DNS servers your devices are expected to use: usually your router and your ISP's resolvers.
ALLOWED_DNS_RESOLVERS = [
    "192.0.2.1",
]

# This PC's address on the home network. Pi captures leave out SSH between the two.
PI_EXCLUDE_HOST = "192.0.2.50"
