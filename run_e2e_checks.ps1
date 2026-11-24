# Simple e2e sanity checks mirroring CMake PASS/FAIL regexes.
$ErrorActionPreference = 'Continue'
$exe = 'build\riscv-decomp.exe'
$elf = 'build\sample.elf'
$script:pass = 0
$script:fail = 0

function Check {
    param([string]$label, [string]$func, [string]$passPattern, [string]$failPattern)
    $out = & $exe --func $func $elf 2>&1 | Out-String
    $ok = $true
    if ($passPattern -and ($out -notmatch $passPattern)) {
        $ok = $false
        Write-Host "FAIL [$label] missing PASS pattern: $passPattern" -ForegroundColor Red
    }
    if ($failPattern -and ($out -match $failPattern)) {
        $ok = $false
        Write-Host "FAIL [$label] matched FAIL pattern: $failPattern" -ForegroundColor Red
    }
    if ($ok) {
        Write-Host "PASS [$label]" -ForegroundColor Green
        $script:pass++
    } else {
        $script:fail++
    }
}

Check 'add'               'add'       'a0 \+ a1'                   $null
Check 'max'               'max'       'if \(a0 < a1\) \{'         $null
Check 'sum_to(while)'     'sum_to'    'while \('                  $null
Check 'main'              'main'      'add\('                     'intptr_t'
Check 'locals'            'locals'    'return a0'                 'intptr_t'
Check 'keepslot'          'keepslot'  'local_8'                   $null
Check 'byteframe'         'byteframe' 'intptr_t'                  $null
Check 'rvc'               'rvc'       'if \('                     'intptr_t'
Check 'loopbreak'         'loopbreak' 'while \(a0 >= 1\)'         $null
Check 'loopexit'          'loopexit'  'break;'                    $null
Check 'loopcont'          'loopcont'  'continue;'                 $null
Check 'ifelse'            'ifelse'    '\} else \{'                $null
Check 'nested'            'nested'    '\} else \{'                $null
Check 'switchfn'          'switchfn'  'switch \(a0\)'             'goto \*'
Check 'switchfn_case0'    'switchfn'  'case 0: goto L_1266'       $null
Check 'switchfn_case3'    'switchfn'  'case 3: goto L_127e'       $null
Check 'switchfn_default'  'switchfn'  'default: goto L_1286'      $null
Check 'indirect'          'computed'  'goto \*'                   'switch \('

Write-Host ""
Write-Host "RESULT: $script:pass passed, $script:fail failed"
if ($script:fail -gt 0) { exit 1 }
