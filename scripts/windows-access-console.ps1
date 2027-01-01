# Fixed operator UI. Private parent pipe only, no vault or network access.
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$window = [Windows.Forms.Form]::new()
$window.Text = 'Agent Credential Bridge | Local operator'
$window.ClientSize = [Drawing.Size]::new(1010,664)
$window.MinimumSize = [Drawing.Size]::new(1000,700)
$window.StartPosition = 'CenterScreen'
$window.Font = [Drawing.Font]::new('Segoe UI',10)
$window.BackColor = [Drawing.Color]::FromArgb(245,247,250)
$window.ForeColor = [Drawing.Color]::FromArgb(24,43,65)
$window.AutoScaleMode = 'Dpi'
$script:frame = $null
$script:refreshing = $false
$script:sent = [Collections.Generic.List[string]]::new()

function Send-OperatorLine([string]$Line) {
  if ($SelfTest) { $script:sent.Add($Line); return }
  [Console]::Out.WriteLine($Line)
  [Console]::Out.Flush()
}

function New-ViewLabel([string]$Caption,[int]$X,[int]$Y,[int]$Width,[int]$Height) {
  $control = [Windows.Forms.Label]::new()
  $control.SetBounds($X,$Y,$Width,$Height)
  $control.Text = $Caption
  $control.TextAlign = 'MiddleLeft'
  $control.UseMnemonic = $false
  $control.AutoEllipsis = $true
  $window.Controls.Add($control)
  return $control
}
function New-ViewButton([string]$Caption,[int]$X,[int]$Y,[int]$Width,[string]$Color) {
  $control = [Windows.Forms.Button]::new()
  $control.SetBounds($X,$Y,$Width,38)
  $control.Text = $Caption
  $control.Enabled = $false
  $control.FlatStyle = 'Flat'
  $control.FlatAppearance.BorderSize = 0
  $control.BackColor = [Drawing.ColorTranslator]::FromHtml($Color)
  $control.ForeColor = [Drawing.Color]::White
  $window.Controls.Add($control)
  return $control
}
$heading = New-ViewLabel 'Local activity' 24 11 350 44
$heading.Font = [Drawing.Font]::new('Segoe UI',17,[Drawing.FontStyle]::Bold)
$notice = New-ViewLabel 'Same-user session   /   Remote revocation unverified' 395 15 590 36
$notice.TextAlign = 'MiddleRight'
$notice.Anchor = 'Top,Right'
$summary = New-ViewLabel 'Waiting for owner' 24 62 374 38
$projectList = [Windows.Forms.ComboBox]::new()
$projectList.DropDownStyle = 'DropDownList'
$projectList.SetBounds(413,68,322,35)
$projectList.Anchor = 'Top,Right'
$window.Controls.Add($projectList)
$lockButton = New-ViewButton 'Lock project locally' 751 62 234 '#963F36'
$lockButton.Anchor = 'Top,Right'

$table = [Windows.Forms.ListView]::new()
$table.SetBounds(24,118,961,232)
$table.Anchor = 'Top,Bottom,Left,Right'
$table.View = 'Details'
$table.FullRowSelect = $true
$table.MultiSelect = $false
$table.HideSelection = $false
$table.HeaderStyle = 'Nonclickable'
$table.AccessibleName = 'Active and waiting jobs'
foreach ($column in @(
  @('Project',146),@('Profile',117),@('Action',166),@('State',160),
  @('Expires UTC',108),@('Job',200)
)) { [void]$table.Columns.Add($column[0],$column[1]) }
$window.Controls.Add($table)
$detail = [Windows.Forms.TextBox]::new()
$detail.SetBounds(24,361,961,78)
$detail.Multiline = $true
$detail.ReadOnly = $true
$detail.ScrollBars = 'Vertical'
$detail.BorderStyle = 'FixedSingle'
$detail.AccessibleName = 'Selected operation and approval scope'
$window.Controls.Add($detail)
$detail.Anchor = 'Bottom,Left,Right'
$detail.BackColor = [Drawing.Color]::White
$stopButton = New-ViewButton 'Stop selected job' 24 451 195 '#465F7B'
$stopButton.Anchor = 'Bottom,Left'
$denyButton = New-ViewButton 'Deny' 654 451 130 '#465F7B'
$approveButton = New-ViewButton 'Approve once' 796 451 189 '#076854'
$denyButton.Anchor = $approveButton.Anchor = 'Bottom,Right'
$uncertain = New-ViewLabel 'Unresolved deliveries' 24 499 961 30
$uncertain.Anchor = 'Bottom,Left,Right'
$history = [Windows.Forms.ListBox]::new()
$history.SetBounds(24,531,961,84)
$history.Anchor = 'Bottom,Left,Right'
$history.AccessibleName = 'Unresolved deliveries'
$window.Controls.Add($history)
$footer = New-ViewLabel 'Closing this window revokes all local grants. An action already sent cannot be recalled.' 24 615 961 33
$footer.Anchor = 'Bottom,Left,Right'

function Get-CurrentJob {
  if ($null -eq $script:frame -or $table.SelectedItems.Count -ne 1) { return $null }
  return $table.SelectedItems[0].Tag
}
function Update-Selection {
  if ($script:refreshing) { return }
  $row = Get-CurrentJob
  $stopButton.Enabled = $null -ne $row
  $canDecide = $null -ne $row -and $row.state -ceq 'awaiting_approval' -and
    $row.effect -cin @('read','write') -and $row.target.Length -gt 0
  $approveButton.Enabled = $denyButton.Enabled = $canDecide
  if ($null -eq $row) {
    $detail.Text = 'Select a job to inspect it. Approval is always for one operation.'
  } else {
    $detail.Text = "$($row.project) / $($row.profile)   |   $($row.action)   |   $($row.id)"
    if ($canDecide) {
      $detail.Text += [Environment]::NewLine + "Confirm one $($row.effect) on $($row.target)   |   $($row.fields) input fields"
    } else {
      $detail.Text += [Environment]::NewLine + "Target $($row.target)   |   $($row.state)   |   Expires at $($row.expires) UTC"
    }
  }
  $index = $projectList.SelectedIndex
  $lockButton.Enabled = $null -ne $script:frame -and $index -ge 0 -and !$script:frame.projects[$index].locked
}
function Set-ViewFrame($Data) {
  $script:refreshing = $true
  $oldJob = Get-CurrentJob
  $oldProject = $projectList.SelectedIndex
  $script:frame = $Data
  $table.BeginUpdate()
  try {
    $table.Items.Clear()
    $waiting = 0
    foreach ($row in $Data.jobs) {
      $item = [Windows.Forms.ListViewItem]::new([string]$row.project)
      foreach ($cell in @($row.profile,$row.action,$row.state,$row.expires,$row.id)) {
        [void]$item.SubItems.Add([string]$cell)
      }
      if ($row.state -ceq 'awaiting_approval') {
        $waiting++
        $item.BackColor = [Drawing.Color]::FromArgb(255,244,215)
      }
      $item.Tag = $row
      [void]$table.Items.Add($item)
      if ($null -ne $oldJob -and $row.id -ceq $oldJob.id) { $item.Selected = $true }
    }
    $summary.Text = "$($table.Items.Count) jobs   /   $waiting awaiting approval"
    $projectList.Items.Clear()
    foreach ($p in $Data.projects) {
      $status = if ($p.locked) { 'locked' } else { 'open' }
      [void]$projectList.Items.Add("$($p.project)   /   $status")
    }
    if ($oldProject -ge 0 -and $oldProject -lt $projectList.Items.Count) {
      $projectList.SelectedIndex = $oldProject
    }
    $uncertain.Text = "Unresolved deliveries   /   $($Data.uncertain)   (latest 8)"
    $history.Items.Clear()
    foreach ($row in $Data.recent) {
      [void]$history.Items.Add("$($row.project)   /   $($row.action)   /   $($row.id)")
    }
  } finally {
    $table.EndUpdate()
    $script:refreshing = $false
  }
  Update-Selection
}
function Invoke-JobDecision([string]$Kind) {
  $row = Get-CurrentJob
  if ($null -eq $row -or $script:refreshing) { return }
  if ($Kind -cne 'stop' -and (!$approveButton.Enabled -or $Kind -cnotin @('approve','deny'))) { return }
  $approveButton.Enabled = $denyButton.Enabled = $stopButton.Enabled = $false
  Send-OperatorLine "$Kind $($row.id)"
}
$table.add_SelectedIndexChanged({ Update-Selection })
$projectList.add_SelectedIndexChanged({ Update-Selection })
$approveButton.add_Click({ Invoke-JobDecision 'approve' })
$denyButton.add_Click({ Invoke-JobDecision 'deny' })
$stopButton.add_Click({ Invoke-JobDecision 'stop' })
$lockButton.add_Click({
  if (!$lockButton.Enabled -or $script:refreshing) { return }
  $projectName = $script:frame.projects[$projectList.SelectedIndex].project
  $lockButton.Enabled = $false
  Send-OperatorLine "lock $projectName"
})

if ($SelfTest) {
  # Exercise controls on a hidden form. Never call Show or ShowDialog.
  [void]$table.Handle
  $fixture = [pscustomobject]@{
    projects = @([pscustomobject]@{project='sample';locked=$false})
    jobs = @([pscustomobject]@{
      id='00000000-0000-4000-8000-000000000001';project='sample';profile='demo'
      action='edit';state='awaiting_approval';target='demo';effect='write';fields=1;expires='10:00:00'
    })
    recent = @(); uncertain = 0
  }
  Set-ViewFrame (ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $fixture -Depth 5 -Compress))
  if ($approveButton.Enabled -or $window.Visible -or $table.Items.Count -ne 1) { throw 'view_invalid' }
  $table.Items[0].Selected = $true
  Update-Selection
  if (!$approveButton.Enabled -or !$denyButton.Enabled -or !$detail.Text.Contains('one write')) { throw 'decision_invalid' }
  Invoke-JobDecision 'deny'
  Invoke-JobDecision 'approve'
  if ($script:sent.Count -ne 1 -or $script:sent[0] -cne "deny $($fixture.jobs[0].id)") { throw 'duplicate_decision' }
  $fixture.jobs[0].state = 'dispatched'
  Set-ViewFrame $fixture
  $table.Items[0].Selected = $true
  Update-Selection
  if ($approveButton.Enabled -or !$stopButton.Enabled) { throw 'stop_invalid' }
  Invoke-JobDecision 'stop'
  if ($script:sent[1] -cne "stop $($fixture.jobs[0].id)") { throw 'stop_wire_invalid' }
  $fixture.jobs = @()
  $fixture.projects[0].locked = $true
  Set-ViewFrame $fixture
  $projectList.SelectedIndex = 0
  Update-Selection
  if ($window.Visible -or $approveButton.Enabled -or $lockButton.Enabled -or $stopButton.Enabled) { throw 'stale_view' }
  $window.Dispose()
  [Console]::Out.WriteLine('desktop_self_test_ok')
  exit 0
}

if (![Console]::IsInputRedirected -or ![Console]::IsOutputRedirected) { exit 1 }
$reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8)
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 80
$script:nextFrame = $null
$timer.add_Tick({
  try {
    if (!$script:nextFrame.IsCompleted) { return }
    $line = $script:nextFrame.GetAwaiter().GetResult()
    if ([string]::IsNullOrEmpty($line) -or $line.Length -gt 131072) { $window.Close(); return }
    Set-ViewFrame (ConvertFrom-Json -InputObject $line)
    $script:nextFrame = $reader.ReadLineAsync()
  } catch { $window.Close() }
})
$window.add_Shown({
  Send-OperatorLine 'ready'
  $script:nextFrame = $reader.ReadLineAsync()
  $timer.Start()
})
$window.add_FormClosed({
  $timer.Stop()
  Send-OperatorLine 'quit'
})
try { [void]$window.ShowDialog() }
finally { $timer.Dispose(); $reader.Dispose(); $window.Dispose() }
