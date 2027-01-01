$p = 'internal\platform\keenetic\firewall.go'
$c = Get-Content $p -Raw
$old = 'if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_MARK", "-j", "QWDTT_BYPASS"); err != nil {' + [Environment]::NewLine + "`t`tb.Rollback(ctx)" + [Environment]::NewLine + "`t`treturn err" + [Environment]::NewLine + "`t}'
$new = $old + [Environment]::NewLine + '\tif err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_MARK", "-j", "MARK", "--set-xmark", mark+"/0xffffffff"); err != nil {' + [Environment]::NewLine + "`t`tb.Rollback(ctx)" + [Environment]::NewLine + "`t`treturn err" + [Environment]::NewLine + "`t}'
$c = $c.Replace($old, $new)
Set-Content $p $c -NoNewline
