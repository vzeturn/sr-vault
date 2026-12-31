# The SDK image has PowerShell for both kinds of processor.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60
SHELL ["pwsh", "-NoProfile", "-Command"]
RUN $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; \
    Install-PSResource -TrustRepository -Scope AllUsers -Name AWS.Tools.SecretsManager -Version 5.0.365; \
    Install-PSResource -TrustRepository -Scope AllUsers -Name SqlServer -Version 22.4.5.1; \
    Install-PSResource -TrustRepository -Scope AllUsers -Name SimplySql -Version 2.2.0.106; \
    Install-PSResource -TrustRepository -Scope AllUsers -Name Posh-SSH -Version 4.0.0
SHELL ["/bin/sh", "-c"]
COPY case /harness/
