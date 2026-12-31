# Windows WinForms secret-entry dialog for agent-callable SM writes.
# Reads a value-free form over stdin. Writes secrets via live:sm-write stdin.
# Emits only value-free JSON on stdout. Never prints secret values.
# Visual theme: warm paper vault ledger. Source is ASCII-only (no mojibake).
param(
  [Parameter(Mandatory = $true)][string]$WriteApprovalFlag,
  [Parameter(Mandatory = $true)][string]$NodePath,
  [Parameter(Mandatory = $true)][long]$DeadlineMs
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[System.Windows.Forms.Application]::EnableVisualStyles()

$bwTypes = @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

public static class BwDraw {
  public static GraphicsPath RoundRect(Rectangle r, int radius) {
    int d = Math.Max(2, radius * 2);
    if (d > r.Width) d = Math.Max(2, r.Width);
    if (d > r.Height) d = Math.Max(2, r.Height);
    GraphicsPath p = new GraphicsPath();
    p.AddArc(r.X, r.Y, d, d, 180, 90);
    p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
    p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
    p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
    p.CloseFigure();
    return p;
  }
}

public static class BwNative {
  [DllImport("user32.dll")]
  public static extern bool SetProcessDPIAware();
  [DllImport("dwmapi.dll")]
  public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
  public static void RoundCorners(IntPtr hwnd) {
    int pref = 2;
    DwmSetWindowAttribute(hwnd, 33, ref pref, 4);
  }
}

public class BwRoundPanel : Panel {
  int _radius = 12;
  int _border = 1;
  int _accent = 0;
  Color _fill = Color.White;
  Color _borderColor = Color.Silver;
  Color _accentColor = Color.Transparent;
  string _caption = "";
  Font _captionFont;
  Color _captionColor = Color.Black;

  public BwRoundPanel() {
    SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
    BackColor = Color.Transparent;
  }

  public int CornerRadius { get { return _radius; } set { _radius = value; Invalidate(); } }
  public int BorderThickness { get { return _border; } set { _border = value; Invalidate(); } }
  public int AccentWidth { get { return _accent; } set { _accent = value; Invalidate(); } }
  public Color FillColor { get { return _fill; } set { _fill = value; Invalidate(); } }
  public Color BorderColor { get { return _borderColor; } set { _borderColor = value; Invalidate(); } }
  public Color AccentColor { get { return _accentColor; } set { _accentColor = value; Invalidate(); } }
  public string Caption { get { return _caption; } set { _caption = value ?? ""; Invalidate(); } }
  public Font CaptionFont { get { return _captionFont; } set { _captionFont = value; Invalidate(); } }
  public Color CaptionColor { get { return _captionColor; } set { _captionColor = value; Invalidate(); } }

  protected override void OnPaintBackground(PaintEventArgs e) { }

  protected override void OnPaint(PaintEventArgs e) {
    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
    Rectangle r = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
    using (GraphicsPath path = BwDraw.RoundRect(r, _radius))
    using (SolidBrush brush = new SolidBrush(_fill))
    using (Pen pen = new Pen(_borderColor, Math.Max(1, _border))) {
      e.Graphics.FillPath(brush, path);
      if (_accent > 0 && _accentColor.A > 0) {
        e.Graphics.SetClip(path);
        using (SolidBrush ab = new SolidBrush(_accentColor)) {
          e.Graphics.FillRectangle(ab, new Rectangle(r.X, r.Y, _accent, r.Height + 1));
        }
        e.Graphics.ResetClip();
      }
      e.Graphics.DrawPath(pen, path);
    }
    if (!string.IsNullOrEmpty(_caption) && _captionFont != null) {
      TextRenderer.DrawText(
        e.Graphics,
        _caption,
        _captionFont,
        ClientRectangle,
        _captionColor,
        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding
      );
    }
  }
}

public class BwRoundButton : Button {
  bool _hover;
  bool _down;
  public int CornerRadius = 10;
  public Color Fill = Color.Navy;
  public Color FillHover = Color.Blue;
  public Color FillDown = Color.DarkBlue;
  public Color FillDisabled = Color.FromArgb(210, 206, 198);
  public Color BorderColor = Color.Transparent;
  public int BorderThickness = 0;

  public BwRoundButton() {
    SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    FlatStyle = FlatStyle.Flat;
    FlatAppearance.BorderSize = 0;
    Cursor = Cursors.Hand;
    TabStop = true;
  }

  protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
  protected override void OnMouseLeave(EventArgs e) { _hover = false; _down = false; Invalidate(); base.OnMouseLeave(e); }
  protected override void OnMouseDown(MouseEventArgs e) {
    if (e.Button == MouseButtons.Left) { _down = true; Invalidate(); }
    base.OnMouseDown(e);
  }
  protected override void OnMouseUp(MouseEventArgs e) { _down = false; Invalidate(); base.OnMouseUp(e); }
  protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
  protected override void OnPaintBackground(PaintEventArgs e) { }

  protected override void OnPaint(PaintEventArgs e) {
    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
    Color fill = !Enabled ? FillDisabled : _down ? FillDown : _hover ? FillHover : Fill;
    int inset = _down ? 1 : 0;
    Rectangle r = new Rectangle(inset, inset, Math.Max(1, Width - 1 - inset * 2), Math.Max(1, Height - 1 - inset * 2));
    using (GraphicsPath path = BwDraw.RoundRect(r, CornerRadius))
    using (SolidBrush brush = new SolidBrush(fill)) {
      e.Graphics.FillPath(brush, path);
      if (BorderThickness > 0 && BorderColor.A > 0) {
        using (Pen pen = new Pen(BorderColor, BorderThickness)) {
          e.Graphics.DrawPath(pen, path);
        }
      }
    }
    Color text = Enabled ? ForeColor : Color.FromArgb(140, 134, 126);
    TextRenderer.DrawText(
      e.Graphics,
      Text,
      Font,
      ClientRectangle,
      text,
      TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding
    );
  }
}
'@

function Write-Result([hashtable]$Object, [int]$Code = 0) {
  $json = ($Object | ConvertTo-Json -Compress -Depth 6)
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $stdout = [Console]::OpenStandardOutput()
  $stdout.Write($bytes, 0, $bytes.Length)
  exit $Code
}

if (-not ('BwRoundPanel' -as [type])) {
  try {
    $fwDir = [System.Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
    Add-Type -TypeDefinition $bwTypes -ReferencedAssemblies @(
      (Join-Path $fwDir 'System.Windows.Forms.dll'),
      (Join-Path $fwDir 'System.Drawing.dll'),
      (Join-Path $fwDir 'System.dll')
    )
  } catch {
    Write-Result @{ ok = $false; code = 'dialog_ui_init_failed' } 1
  }
}

try { [void][BwNative]::SetProcessDPIAware() } catch { }

function Measure-UiText([string]$Text, [System.Drawing.Font]$Font, [int]$Width) {
  if ([string]::IsNullOrEmpty($Text)) { return 0 }
  $flags = [System.Windows.Forms.TextFormatFlags]::WordBreak -bor [System.Windows.Forms.TextFormatFlags]::TextBoxControl -bor [System.Windows.Forms.TextFormatFlags]::NoPadding
  $size = [System.Windows.Forms.TextRenderer]::MeasureText(
    $Text,
    $Font,
    (New-Object System.Drawing.Size($Width, 4096)),
    $flags
  )
  return [Math]::Max(16, $size.Height)
}

function New-Chip {
  param(
    [string]$Text,
    [System.Drawing.Color]$Fore,
    [System.Drawing.Color]$Back,
    [System.Drawing.Color]$Border
  )
  $panel = New-Object BwRoundPanel
  $panel.Height = 24
  $panel.CornerRadius = 12
  $panel.FillColor = $Back
  $panel.BorderColor = $Border
  $panel.BorderThickness = 1
  $width = [System.Windows.Forms.TextRenderer]::MeasureText($Text, $fontChip).Width + 20
  $panel.Width = $width
  $panel.Caption = $Text
  $panel.CaptionFont = $fontChip
  $panel.CaptionColor = $Fore
  return $panel
}

# Warm paper vault ledger
$cCanvas     = [System.Drawing.Color]::FromArgb(243, 241, 236)
$cCard       = [System.Drawing.Color]::FromArgb(255, 255, 255)
$cInk        = [System.Drawing.Color]::FromArgb(28, 25, 23)
$cMuted      = [System.Drawing.Color]::FromArgb(92, 86, 80)
$cLine       = [System.Drawing.Color]::FromArgb(228, 223, 215)
$cInput      = [System.Drawing.Color]::FromArgb(250, 248, 244)
$cInputBorder = [System.Drawing.Color]::FromArgb(214, 208, 198)
$cAccent     = [System.Drawing.Color]::FromArgb(30, 64, 175)
$cAccentHover = [System.Drawing.Color]::FromArgb(37, 78, 201)
$cAccentDown = [System.Drawing.Color]::FromArgb(23, 49, 140)
$cAccentSoft = [System.Drawing.Color]::FromArgb(238, 242, 255)
$cPublic     = [System.Drawing.Color]::FromArgb(15, 118, 110)
$cPublicBg   = [System.Drawing.Color]::FromArgb(240, 253, 250)
$cPublicLine = [System.Drawing.Color]::FromArgb(153, 246, 228)
$cSecret     = [System.Drawing.Color]::FromArgb(180, 83, 9)
$cSecretBg   = [System.Drawing.Color]::FromArgb(255, 247, 237)
$cSecretLine = [System.Drawing.Color]::FromArgb(253, 186, 116)
$cDanger     = [System.Drawing.Color]::FromArgb(185, 28, 28)
$cCancelFill = [System.Drawing.Color]::FromArgb(255, 255, 255)
$cCancelHover = [System.Drawing.Color]::FromArgb(250, 248, 244)
$cDisabled   = [System.Drawing.Color]::FromArgb(210, 206, 198)

$fontTitle = New-Object System.Drawing.Font('Segoe UI Semibold', 15)
$fontBody  = New-Object System.Drawing.Font('Segoe UI', 9.5)
$fontSmall = New-Object System.Drawing.Font('Segoe UI', 8.5)
$fontChip  = New-Object System.Drawing.Font('Segoe UI Semibold', 8)
$fontLabel = New-Object System.Drawing.Font('Segoe UI Semibold', 10)
$fontMono  = New-Object System.Drawing.Font('Consolas', 8.5)
$fontIcon  = $null
try { $fontIcon = New-Object System.Drawing.Font('Segoe MDL2 Assets', 13) } catch { $fontIcon = $null }

if ($WriteApprovalFlag -cne '--i-approve-secrets-manager-machine-write' -or -not [Console]::IsInputRedirected) {
  Write-Result @{ ok = $false; code = 'approval_flag_required' } 1
}
$BridgeRoot = Split-Path -Parent $PSScriptRoot

if (-not [IO.Path]::IsPathRooted($NodePath) -or [IO.Path]::GetFileName($NodePath) -ine 'node.exe' -or
    -not (Test-Path -LiteralPath $NodePath -PathType Leaf)) {
  Write-Result @{ ok = $false; code = 'node_missing' } 1
}

[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
$formRaw = [Console]::In.ReadToEnd()
$formObj = $formRaw | ConvertFrom-Json
if ($null -eq $formObj -or $null -eq $formObj.fields) {
  Write-Result @{ ok = $false; code = 'form_parse_failed' } 1
}

$fields = @($formObj.fields)
if ($fields.Count -lt 1 -or $fields.Count -gt 8) {
  Write-Result @{ ok = $false; code = 'invalid_field_count' } 1
}

$writeScript = Join-Path $BridgeRoot 'scripts\run-secrets-manager-write.mjs'
if (-not (Test-Path -LiteralPath $writeScript)) {
  Write-Result @{ ok = $false; code = 'write_script_absent' } 1
}

if ([string]$formObj.projectId -cnotmatch '^[a-f0-9-]{36}$' -or [string]$formObj.project -cnotmatch '^[a-z][a-z0-9_-]{1,31}$') {
  Write-Result @{ ok = $false; code = 'invalid_project' } 1
}
foreach ($f in $fields) {
  if ([string]$f.sm_key -cnotmatch '^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$' -or
      $f.action -cnotin @('create','update') -or
      ($f.action -ceq 'update' -and [string]$f.revision -cnotmatch '^[a-f0-9]{64}$')) {
    Write-Result @{ ok = $false; code = 'invalid_form' } 1
  }
}

$formWidth = 580
$contentLeft = 28
$contentWidth = 524
$cardWidth = 524
$innerPad = 18
$innerLeft = $innerPad + 6
$innerWidth = $cardWidth - $innerLeft - $innerPad

$ui = New-Object System.Windows.Forms.Form
$ui.Text = [string]$formObj.title
$ui.StartPosition = 'CenterScreen'
$ui.FormBorderStyle = 'FixedDialog'
$ui.MaximizeBox = $false
$ui.MinimizeBox = $false
$ui.ShowInTaskbar = $true
$ui.ShowIcon = $false
$ui.TopMost = $true
$ui.BackColor = $cCanvas
$ui.ForeColor = $cInk
$ui.Font = $fontBody
$ui.KeyPreview = $true
$ui.Width = $formWidth

try {
  $prop = $ui.GetType().GetProperty('DoubleBuffered', [Reflection.BindingFlags]'Instance,NonPublic')
  if ($null -ne $prop) { $prop.SetValue($ui, $true, $null) }
} catch { }

$header = New-Object System.Windows.Forms.Panel
$header.Location = New-Object System.Drawing.Point(0, 0)
$header.Width = $formWidth
$header.BackColor = $cCanvas
$ui.Controls.Add($header)

$hy = 22
if ($null -ne $fontIcon) {
  $iconHost = New-Object BwRoundPanel
  $iconHost.Location = New-Object System.Drawing.Point($contentLeft, $hy)
  $iconHost.Size = New-Object System.Drawing.Size(40, 40)
  $iconHost.CornerRadius = 12
  $iconHost.FillColor = $cAccentSoft
  $iconHost.BorderColor = [System.Drawing.Color]::FromArgb(199, 210, 254)
  $iconHost.BorderThickness = 1
  $iconHost.Caption = [string][char]0xE72E
  $iconHost.CaptionFont = $fontIcon
  $iconHost.CaptionColor = $cAccent
  $header.Controls.Add($iconHost)
  $titleLeft = $contentLeft + 52
  $titleWidth = $contentWidth - 52
} else {
  $titleLeft = $contentLeft
  $titleWidth = $contentWidth
}

$title = New-Object System.Windows.Forms.Label
$title.Location = New-Object System.Drawing.Point($titleLeft, ($hy + 8))
$title.Size = New-Object System.Drawing.Size($titleWidth, 28)
$title.Font = $fontTitle
$title.ForeColor = $cInk
$title.BackColor = $cCanvas
$title.Text = [string]$formObj.title
$title.AutoEllipsis = $true
$header.Controls.Add($title)
$hy = 74

$infoText = [string]$formObj.info
$infoHeight = Measure-UiText $infoText $fontBody $contentWidth
$lblInfo = New-Object System.Windows.Forms.Label
$lblInfo.Location = New-Object System.Drawing.Point($contentLeft, $hy)
$lblInfo.Size = New-Object System.Drawing.Size($contentWidth, $infoHeight)
$lblInfo.Font = $fontBody
$lblInfo.ForeColor = $cMuted
$lblInfo.BackColor = $cCanvas
$lblInfo.Text = $infoText
$header.Controls.Add($lblInfo)
$hy += ($infoHeight + 14)

$chipProject = New-Chip -Text ([string]$formObj.project) -Fore $cAccent -Back $cAccentSoft -Border ([System.Drawing.Color]::FromArgb(199, 210, 254))
$chipProject.Location = New-Object System.Drawing.Point($contentLeft, $hy)
$header.Controls.Add($chipProject)

$chipSm = New-Chip -Text 'Secrets Manager' -Fore $cMuted -Back $cCard -Border $cLine
$chipSm.Location = New-Object System.Drawing.Point(($contentLeft + $chipProject.Width + 8), $hy)
$header.Controls.Add($chipSm)
$hy += 36

$rule = New-Object System.Windows.Forms.Panel
$rule.BackColor = $cLine
$rule.Location = New-Object System.Drawing.Point($contentLeft, $hy)
$rule.Size = New-Object System.Drawing.Size($contentWidth, 1)
$header.Controls.Add($rule)
$hy += 12
$header.Height = $hy

$fieldsHost = New-Object System.Windows.Forms.Panel
$fieldsHost.Location = New-Object System.Drawing.Point(0, $header.Height)
$fieldsHost.Width = $formWidth
$fieldsHost.BackColor = $cCanvas
$fieldsHost.AutoScroll = $true
$ui.Controls.Add($fieldsHost)

$fy = 8
$inputBoxes = @{}

foreach ($field in $fields) {
  $isSecret = $true
  if ($null -ne $field.PSObject.Properties['secret']) {
    $isSecret = [bool]$field.secret
  } elseif ([string]$field.kind -eq 'text') {
    $isSecret = $false
  }

  $hintText = ''
  if ($null -ne $field.hint -and [string]$field.hint -ne '') {
    $hintText = [string]$field.hint
  }
  $hintH = 0
  if ($hintText -ne '') {
    $hintH = Measure-UiText $hintText $fontSmall $innerWidth
  }

  $cardH = 14 + 22 + 18 + $(if ($hintH -gt 0) { $hintH + 8 } else { 0 }) + 42 + 16
  $card = New-Object BwRoundPanel
  $card.Location = New-Object System.Drawing.Point($contentLeft, $fy)
  $card.Size = New-Object System.Drawing.Size($cardWidth, $cardH)
  $card.CornerRadius = 14
  $card.FillColor = $cCard
  $card.BorderColor = $cLine
  $card.BorderThickness = 1
  $card.AccentWidth = 5
  if ($isSecret) {
    $card.AccentColor = $cSecret
  } else {
    $card.AccentColor = $cPublic
  }
  $fieldsHost.Controls.Add($card)

  $cy = 14
  $req = if ($field.required -eq $true) { '' } else { '  (optional)' }
  $lbl = New-Object System.Windows.Forms.Label
  $lbl.Location = New-Object System.Drawing.Point($innerLeft, $cy)
  $lbl.Size = New-Object System.Drawing.Size(($innerWidth - 230), 22)
  $lbl.Font = $fontLabel
  $lbl.ForeColor = $cInk
  $lbl.BackColor = $cCard
  $lbl.Text = ([string]$field.label + $req)
  $lbl.AutoEllipsis = $true
  $card.Controls.Add($lbl)

  if ($isSecret) {
    $badge = New-Chip -Text ([string]$field.preview) -Fore $cSecret -Back $cSecretBg -Border $cSecretLine
  } else {
    $badge = New-Chip -Text ([string]$field.preview) -Fore $cPublic -Back $cPublicBg -Border $cPublicLine
  }
  $badge.Location = New-Object System.Drawing.Point(($cardWidth - $innerPad - $badge.Width), $cy)
  $card.Controls.Add($badge)
  $cy += 24

  $keyHint = New-Object System.Windows.Forms.Label
  $keyHint.Location = New-Object System.Drawing.Point($innerLeft, $cy)
  $keyHint.Size = New-Object System.Drawing.Size($innerWidth, 16)
  $keyHint.Font = $fontMono
  $keyHint.ForeColor = $cMuted
  $keyHint.BackColor = $cCard
  $keyHint.Text = [string]$field.sm_key
  $card.Controls.Add($keyHint)
  $cy += 20

  if ($hintH -gt 0) {
    $hint = New-Object System.Windows.Forms.Label
    $hint.Location = New-Object System.Drawing.Point($innerLeft, $cy)
    $hint.Size = New-Object System.Drawing.Size($innerWidth, $hintH)
    $hint.Font = $fontSmall
    $hint.ForeColor = $cMuted
    $hint.BackColor = $cCard
    $hint.Text = $hintText
    $card.Controls.Add($hint)
    $cy += ($hintH + 8)
  }

  $isPassword = $isSecret
  $inputHost = New-Object BwRoundPanel
  $inputHost.Location = New-Object System.Drawing.Point($innerLeft, $cy)
  $inputHost.Size = New-Object System.Drawing.Size($innerWidth, 42)
  $inputHost.CornerRadius = 10
  $inputHost.FillColor = $cInput
  $inputHost.BorderColor = $cInputBorder
  $inputHost.BorderThickness = 1
  $card.Controls.Add($inputHost)

  $toggleW = 0
  if ($isPassword) { $toggleW = 52 }

  $box = New-Object System.Windows.Forms.TextBox
  $box.Location = New-Object System.Drawing.Point(12, 11)
  $box.Size = New-Object System.Drawing.Size(($innerWidth - 24 - $toggleW), 20)
  $box.Font = $fontBody
  $box.BackColor = $cInput
  $box.ForeColor = $cInk
  $box.BorderStyle = 'None'
  $maxLen = if ($null -ne $field.max_length) { [int]$field.max_length } else { 4096 }
  $box.MaxLength = $maxLen
  if ($isPassword) {
    $box.UseSystemPasswordChar = $true
  }
  $inputHost.Controls.Add($box)

  $box.Add_GotFocus({
    $this.Parent.BorderColor = $cAccent
    $this.Parent.Invalidate()
  })
  $box.Add_LostFocus({
    $this.Parent.BorderColor = $cInputBorder
    $this.Parent.Invalidate()
  })

  if ($isPassword) {
    $toggle = New-Object System.Windows.Forms.Button
    $toggle.Text = 'Show'
    $toggle.Font = $fontChip
    $toggle.ForeColor = $cAccent
    $toggle.BackColor = $cInput
    $toggle.FlatStyle = 'Flat'
    $toggle.FlatAppearance.BorderSize = 0
    $toggle.Cursor = [System.Windows.Forms.Cursors]::Hand
    $toggle.Location = New-Object System.Drawing.Point(($innerWidth - 56), 6)
    $toggle.Size = New-Object System.Drawing.Size(48, 30)
    $toggle.TabStop = $false
    $toggle.Tag = $box
    $toggle.Add_Click({
      $target = [System.Windows.Forms.TextBox]$this.Tag
      $target.UseSystemPasswordChar = -not $target.UseSystemPasswordChar
      if ($target.UseSystemPasswordChar) { $this.Text = 'Show' } else { $this.Text = 'Hide' }
    })
    $inputHost.Controls.Add($toggle)
  }

  $inputBoxes[[string]$field.sm_key] = @{
    Box = $box
    Field = $field
  }
  $fy += ($cardH + 12)
}

$fieldsContentH = $fy + 4
$fieldsViewH = [Math]::Min(440, [Math]::Max(120, $fieldsContentH))
$fieldsHost.Height = $fieldsViewH
$fieldsHost.AutoScrollMinSize = New-Object System.Drawing.Size(0, $fieldsContentH)

$footer = New-Object System.Windows.Forms.Panel
$footer.Width = $formWidth
$footer.Height = 96
$footer.BackColor = $cCanvas
$footer.Location = New-Object System.Drawing.Point(0, ($header.Height + $fieldsViewH))
$ui.Controls.Add($footer)

$footRule = New-Object System.Windows.Forms.Panel
$footRule.BackColor = $cLine
$footRule.Location = New-Object System.Drawing.Point($contentLeft, 0)
$footRule.Size = New-Object System.Drawing.Size($contentWidth, 1)
$footer.Controls.Add($footRule)

$status = New-Object System.Windows.Forms.Label
$status.Location = New-Object System.Drawing.Point($contentLeft, 12)
$status.Size = New-Object System.Drawing.Size(($contentWidth - 232), 40)
$status.Font = $fontSmall
$status.ForeColor = $cDanger
$status.BackColor = $cCanvas
$status.Text = ''
$footer.Controls.Add($status)

$btnCancel = New-Object BwRoundButton
$btnCancel.Text = 'Cancel'
$btnCancel.Location = New-Object System.Drawing.Point(($contentLeft + $contentWidth - 220), 40)
$btnCancel.Size = New-Object System.Drawing.Size(100, 40)
$btnCancel.Font = $fontBody
$btnCancel.ForeColor = $cInk
$btnCancel.Fill = $cCancelFill
$btnCancel.FillHover = $cCancelHover
$btnCancel.FillDown = $cLine
$btnCancel.FillDisabled = $cDisabled
$btnCancel.BorderColor = $cInputBorder
$btnCancel.BorderThickness = 1
$btnCancel.CornerRadius = 10
$btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$footer.Controls.Add($btnCancel)
$ui.CancelButton = $btnCancel

$btnOk = New-Object BwRoundButton
$btnOk.Text = 'Save'
$btnOk.Location = New-Object System.Drawing.Point(($contentLeft + $contentWidth - 108), 40)
$btnOk.Size = New-Object System.Drawing.Size(108, 40)
$btnOk.Font = $fontLabel
$btnOk.ForeColor = [System.Drawing.Color]::White
$btnOk.Fill = $cAccent
$btnOk.FillHover = $cAccentHover
$btnOk.FillDown = $cAccentDown
$btnOk.FillDisabled = $cDisabled
$btnOk.CornerRadius = 10
$footer.Controls.Add($btnOk)
$ui.AcceptButton = $btnOk

$ui.ClientSize = New-Object System.Drawing.Size($formWidth, ($header.Height + $fieldsViewH + $footer.Height))

$ui.Add_Shown({
  try { [BwNative]::RoundCorners($ui.Handle) } catch { }
  $ui.TopMost = $true
  $ui.Activate()
  $ui.BringToFront()
  [void][System.Windows.Forms.Application]::DoEvents()
  $firstKey = [string]$fields[0].sm_key
  if ($inputBoxes.ContainsKey($firstKey)) { $inputBoxes[$firstKey].Box.Focus() }
})

function Clear-SecretBoxes {
  foreach ($key in @($inputBoxes.Keys)) {
    $inputBoxes[$key].Box.Text = ''
  }
}

function Set-DialogBusy([bool]$Busy) {
  $btnOk.Enabled = -not $Busy
  $fieldsHost.Enabled = -not $Busy
  foreach ($key in @($inputBoxes.Keys)) {
    $inputBoxes[$key].Box.Enabled = -not $Busy
  }
}

$script:Saving = $false
$script:StopRequested = $false
$script:WriteReport = $null
$script:Active = $null
$script:Queue = @()
$script:Actions = @{}
$script:Unknown = @()
$script:Timings = @()
$script:Public = @{}
$script:Next = 0
$script:Opened = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 80

function Complete-Save([string]$Code) {
  $timer.Stop()
  $script:Saving = $false
  if ($null -ne $script:Active) {
    try { if (-not $script:Active.HasExited) { $script:Active.Kill() } } catch { }
    $script:Active.Dispose()
    $script:Active = $null
  }
  $ok = $Code -eq 'saved'
  $script:WriteReport = @{
    ok = $ok
    cancelled = ($Code -eq 'cancelled')
    code = $Code
    actions = $script:Actions
    unknown = $script:Unknown
    timings = $script:Timings
    public_values = $(if ($ok) { $script:Public } else { @{} })
  }
  Clear-SecretBoxes
  $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
  $btnCancel.Text = 'Close'
  $btnCancel.Enabled = $true
  $btnOk.Visible = $false
  $status.ForeColor = $cDanger
  if ($ok) {
    $ui.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $ui.Close()
    return
  }
  $open = $script:Queue.Count - $script:Actions.Count - $script:Unknown.Count
  $status.Height = 75
  $status.Text = ("Saved {0} | Open {1} | Unknown {2}" -f $script:Actions.Count, $open, $script:Unknown.Count) +
    [Environment]::NewLine + 'Check status before trying again.'
}

function Request-SaveStop {
  if (-not $script:Saving) { return }
  $script:StopRequested = $true
  $btnCancel.Enabled = $false
  $status.Text = 'Stopping after the active field...'
}

$ui.Add_FormClosing({
  param($sender, $eventArgs)
  if ($script:Saving) {
    $eventArgs.Cancel = $true
    Request-SaveStop
  }
})
$btnCancel.Add_Click({ Request-SaveStop })

function Start-NextWrite {
  if ($script:Next -ge $script:Queue.Count) { Complete-Save 'saved'; return }
  if ($script:StopRequested) { Complete-Save 'cancelled'; return }
  if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge $DeadlineMs) { Complete-Save 'write_timeout'; return }

  $field = $script:Queue[$script:Next]
  $key = [string]$field.sm_key
  $status.Text = "Saving $($script:Next + 1) of $($script:Queue.Count)" + [Environment]::NewLine + $key
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $NodePath
  $guard = if ($field.action -ceq 'create') { '--create-only' } else { "--expected-revision $($field.revision)" }
  $psi.Arguments = '"{0}" {1} --project "{2}" --key "{3}" {4} --deadline-ms {5} --expected-project {6}' -f $writeScript, $WriteApprovalFlag, $formObj.project, $key, $guard, $DeadlineMs, $formObj.projectId
  $psi.WorkingDirectory = $BridgeRoot
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  [void]$proc.Start()
  $script:Active = $proc

  # Treat every active write as unknown until we receive a typed result.
  $script:Unknown = @($key)
  $script:OutTask = $proc.StandardOutput.ReadToEndAsync()
  $script:ErrTask = $proc.StandardError.ReadToEndAsync()
  $value = $inputBoxes[$key].Box.Text
  if (-not $field.secret) { $script:Public[$key] = $value }
  $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($value)
  $script:InputTask = $proc.StandardInput.BaseStream.WriteAsync($bytes, 0, $bytes.Length)
  $inputBoxes[$key].Box.Text = ''
}

function Update-Save {
  if ($null -eq $script:Active) { Start-NextWrite; return }
  $proc = $script:Active
  if ($null -ne $script:InputTask -and $script:InputTask.IsCompleted) {
    if ($script:InputTask.IsFaulted) { Complete-Save 'write_unknown'; return }
    $proc.StandardInput.Close()
    $script:InputTask = $null
  }
  if (-not ($proc.HasExited -and $script:OutTask.IsCompleted -and $script:ErrTask.IsCompleted)) {
    if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -gt ($DeadlineMs + 500)) {
      Complete-Save 'write_timeout'
    }
    return
  }
  $raw = $script:OutTask.Result
  if ($raw.Length -gt 16384) { Complete-Save 'write_unknown'; return }
  $report = $raw | ConvertFrom-Json
  $script:Timings += @($report.timings)
  $field = $script:Queue[$script:Next]
  $key = [string]$field.sm_key
  if ($proc.ExitCode -ne 0 -or $report.ok -ne $true) {
    if ($report.outcome -ceq 'not_written') { $script:Unknown = @() }
    Complete-Save 'write_failed'
    return
  }
  $expected = if ($field.action -ceq 'create') { 'created' } else { 'updated' }
  if ($report.action -cne $expected -or $report.outcome -cne 'written' -or $report.live_secret_written -ne $true) {
    Complete-Save 'write_unknown'
    return
  }
  $script:Unknown = @()
  $script:Actions[$key] = $expected
  $script:Next++
  $proc.Dispose()
  $script:Active = $null
  # Return to the message pump before the next field, so Cancel wins.
}

$timer.Add_Tick({
  try { Update-Save } catch { Complete-Save 'write_unknown' }
})

$btnOk.Add_Click({
  if ($script:Saving -or $null -ne $script:WriteReport) { return }
  $status.ForeColor = $cDanger
  $script:Queue = @()
  foreach ($field in $fields) {
    $key = [string]$field.sm_key
    $box = $inputBoxes[$key].Box
    $length = $box.Text.Length
    if ($length -eq 0 -and -not $field.required) { continue }
    if ($length -eq 0 -or $length -lt $field.min_length -or $length -gt $field.max_length) {
      $status.Text = ('Check value length for ' + $key)
      [void]$box.Focus()
      return
    }
    $script:Queue += $field
  }
  if (-not $script:Queue.Count) { $status.Text = 'Nothing to save.'; return }
  $script:Timings += @{ phase = 'dialog'; ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $script:Opened; outcome = 'ok' }
  $script:Saving = $true
  $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::None
  $btnCancel.Text = 'Stop'
  Set-DialogBusy $true
  $status.ForeColor = $cMuted
  $status.Text = 'Preparing to save...'
  $timer.Start()
})

[void]$ui.ShowDialog()
$timer.Dispose()
Clear-SecretBoxes
$ui.Dispose()
if ($null -ne $script:WriteReport) { Write-Result $script:WriteReport }
Write-Result @{ ok = $false; cancelled = $true; code = 'cancelled' }
