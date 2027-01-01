$p="internal\\platform\\keenetic\\firewall.go"
$c=Get-Content $p -Raw
$ins=@"
if _, _, err := b.Runner.Run(ctx, ""ip"", ""link"", ""show"", ""dev"", p.TUN); err != nil {
    _ = b.run(ctx, ""/bin/ndmc"", ""-c"", ""interface ""+p.TUN)
    _ = b.run(ctx, ""/bin/ndmc"", ""-c"", ""interface ""+p.TUN+"" ip address ""+p.TUNAddr)
    _ = b.run(ctx, ""/bin/ndmc"", ""-c"", ""interface ""+p.TUN+"" up"")
}
"@
$c=$c -replace "(?m)(\\s*if err := b\\.run\\(ctx, \"ip\", \"route\", \"replace\")", ($ins + "$1")
Set-Content $p $c -NoNewline
