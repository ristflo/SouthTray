# Compatibility entry point for existing commands.
param([string]$Preview = '', [string]$OutputFile)
& (Join-Path $PSScriptRoot 'Build-SouthTrayIcon.ps1') @PSBoundParameters
