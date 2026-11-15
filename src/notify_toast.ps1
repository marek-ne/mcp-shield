# mcp-shield block notification (Windows toast).
#
# Passed to powershell.exe as the -Command text. Title and body arrive as JSON
# on stdin and are added as text nodes, so nothing chosen by the agent is
# parsed as script or as toast XML. Failure is silent: a notification is a
# courtesy, the block itself already happened.
#
# This file must not contain double-quote characters.
$ErrorActionPreference = 'Stop'
try {
    $stdin = New-Object IO.StreamReader([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)
    $p = $stdin.ReadToEnd() | ConvertFrom-Json
    if (-not $p -or -not $p.title) { throw 'no payload' }
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $template = [Windows.UI.Notifications.ToastTemplateType]::ToastText02
    $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent($template)
    $lines = $xml.GetElementsByTagName('text')
    [void]$lines.Item(0).AppendChild($xml.CreateTextNode([string]$p.title))
    [void]$lines.Item(1).AppendChild($xml.CreateTextNode([string]$p.body))
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    # Toasts need a registered application identity; Windows PowerShell's own
    # works without installing anything.
    $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show($toast)
    [Console]::Out.Write('SHOWN')
} catch {
    [Console]::Out.Write('FAILED')
}
