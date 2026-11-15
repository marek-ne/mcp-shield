# mcp-shield approval dialog (Windows).
#
# Passed to powershell.exe as the -Command text. The request (server, tool,
# reason, arguments) arrives as JSON on stdin and is only ever assigned to
# text properties: nothing chosen by the agent is parsed as script or XAML.
# Prints exactly ALLOW or DENY. Every error path, closing the window, Enter,
# Esc and the countdown all end in DENY.
#
# This file must not contain double-quote characters (it travels as a single
# command-line argument).
$ErrorActionPreference = 'Stop'
$state = @{ result = 'DENY'; left = 30 }
try {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $stdin = New-Object IO.StreamReader([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)
    $p = $stdin.ReadToEnd() | ConvertFrom-Json
    $state.left = [Math]::Max(3, [int]$p.timeout_secs)
    $xaml = @'
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
        xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
        Title='mcp-shield' Width='560' SizeToContent='Height' ResizeMode='NoResize'
        WindowStartupLocation='CenterScreen' Topmost='True' ShowInTaskbar='True'
        Background='#FFFFFF' FontFamily='Segoe UI' FontSize='13.5' UseLayoutRounding='True'
        TextOptions.TextFormattingMode='Display'>
  <StackPanel>
    <Border Background='#FDF1D6' Padding='20,14,20,14'>
      <DockPanel>
        <Viewbox DockPanel.Dock='Left' Width='30' Height='30' Margin='0,0,14,0' VerticalAlignment='Center'>
          <Path Fill='#8A5A00' Data='M12,2 L20,5 L20,11 C20,16 16.6,20.4 12,22 C7.4,20.4 4,16 4,11 L4,5 Z'/>
        </Viewbox>
        <StackPanel>
          <TextBlock Text='Approval needed' FontSize='17' FontWeight='SemiBold' Foreground='#3D2A00'/>
          <TextBlock Text='An AI agent wants to run an action that your policy marks as risky.'
                     Foreground='#6B4A00' TextWrapping='Wrap'/>
        </StackPanel>
      </DockPanel>
    </Border>
    <Grid Margin='20,16,20,2'>
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width='74'/>
        <ColumnDefinition Width='*'/>
      </Grid.ColumnDefinitions>
      <Grid.RowDefinitions>
        <RowDefinition Height='Auto'/>
        <RowDefinition Height='Auto'/>
        <RowDefinition Height='Auto'/>
      </Grid.RowDefinitions>
      <TextBlock Grid.Row='0' Text='Server' Foreground='#5D6672' Margin='0,3,0,3'/>
      <TextBlock Grid.Row='0' Grid.Column='1' x:Name='Server' FontWeight='SemiBold' TextWrapping='Wrap' Margin='0,3,0,3'/>
      <TextBlock Grid.Row='1' Text='Tool' Foreground='#5D6672' Margin='0,3,0,3'/>
      <TextBlock Grid.Row='1' Grid.Column='1' x:Name='Tool' FontWeight='SemiBold' FontFamily='Consolas' TextWrapping='Wrap' Margin='0,3,0,3'/>
      <TextBlock Grid.Row='2' Text='Why' Foreground='#5D6672' Margin='0,3,0,3'/>
      <TextBlock Grid.Row='2' Grid.Column='1' x:Name='Reason' TextWrapping='Wrap' Margin='0,3,0,3'/>
    </Grid>
    <TextBlock Text='Arguments' Foreground='#5D6672' Margin='20,10,20,4'/>
    <TextBox x:Name='Args' IsReadOnly='True' IsTabStop='False' FontFamily='Consolas' FontSize='12.5'
             TextWrapping='Wrap' VerticalScrollBarVisibility='Auto' MinHeight='56' MaxHeight='200'
             Background='#F3F5F8' BorderBrush='#E3E6EA' Padding='8' Margin='20,0,20,0'/>
    <TextBlock Text='Allowing lets this one call through. It does not change the policy.'
               Foreground='#5D6672' FontSize='12.5' TextWrapping='Wrap' Margin='20,10,20,0'/>
    <Border Background='#F6F7F9' BorderBrush='#E3E6EA' BorderThickness='0,1,0,0' Padding='20,12,20,12' Margin='0,16,0,0'>
      <DockPanel>
        <StackPanel DockPanel.Dock='Right' Orientation='Horizontal'>
          <Button x:Name='Allow' Content='Allow once' MinWidth='108' Height='32' Margin='0,0,10,0' IsEnabled='False'/>
          <Button x:Name='Deny' Content='Deny' MinWidth='108' Height='32' IsDefault='True' IsCancel='True' FontWeight='SemiBold'/>
        </StackPanel>
        <TextBlock x:Name='Count' VerticalAlignment='Center' Foreground='#5D6672'/>
      </DockPanel>
    </Border>
  </StackPanel>
</Window>
'@
    $w = [Windows.Markup.XamlReader]::Parse($xaml)
    $w.FindName('Server').Text = [string]$p.server
    $w.FindName('Tool').Text = [string]$p.tool
    $w.FindName('Reason').Text = [string]$p.reason
    $w.FindName('Args').Text = [string]$p.args
    $allow = $w.FindName('Allow')
    $deny = $w.FindName('Deny')
    $count = $w.FindName('Count')
    $count.Text = 'Denies automatically in {0} s' -f $state.left
    $allow.Add_Click({ $state.result = 'ALLOW'; $w.Close() })
    $deny.Add_Click({ $w.Close() })
    $tick = New-Object Windows.Threading.DispatcherTimer
    $tick.Interval = [TimeSpan]::FromSeconds(1)
    $tick.Add_Tick({
        $state.left = $state.left - 1
        if ($state.left -le 0) { $w.Close() }
        else { $count.Text = 'Denies automatically in {0} s' -f $state.left }
    })
    # The window can appear while the user is typing or clicking elsewhere:
    # Allow only becomes clickable after a moment, and Enter means Deny.
    $arm = New-Object Windows.Threading.DispatcherTimer
    $arm.Interval = [TimeSpan]::FromMilliseconds(1200)
    $arm.Add_Tick({ $arm.Stop(); $allow.IsEnabled = $true })
    $w.Add_Loaded({ $tick.Start(); $arm.Start(); [void]$w.Activate(); [void]$deny.Focus() })
    [void]$w.ShowDialog()
    $tick.Stop()
} catch {
    $state.result = 'DENY'
}
[Console]::Out.Write($state.result)
