# Замеряем появление содержимого обзора в клиентской области собственного окна.
param(
    [Parameter(Mandatory)][string]$Previous,
    [Parameter(Mandatory)][string]$Current,
    [string]$Report='build/first-frame.json'
)
$ErrorActionPreference='Stop'
if (Get-Process R2W,r2w-desktop,R2W-Engine -ErrorAction SilentlyContinue) {throw 'Для сравнения нужен отдельный сеанс R2W'}
$files=@{previous=(Resolve-Path $Previous).Path;current=(Resolve-Path $Current).Path}
$base=New-Item -ItemType Directory -Path "build/frames-$([guid]::NewGuid().ToString('N'))"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PanelFrame {
    [DllImport("user32.dll")] static extern IntPtr FindWindowW(IntPtr cls,[MarshalAs(UnmanagedType.LPWStr)]string title);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint id);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h,[Out] int[] r);
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);
    [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr h,uint msg,IntPtr wp,IntPtr lp);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
    [DllImport("gdi32.dll")] static extern IntPtr CreateDIBSection(IntPtr dc,int[] info,uint usage,out IntPtr bits,IntPtr map,uint offset);
    [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc,IntPtr resource);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr resource);
    [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
    public static IntPtr Find(uint owner) {
        IntPtr h=FindWindowW(IntPtr.Zero,"R2W Portable");
        uint id;
        GetWindowThreadProcessId(h,out id);
        return (id==owner && IsWindowVisible(h))?h:IntPtr.Zero;
    }
    public static bool Light(IntPtr h) {
        var rect=new int[4];
        if (!GetClientRect(h,rect)) return false;
        double scale=GetDpiForWindow(h)/96.0;
        if (Math.Abs(rect[2]/scale-1180)>2 || Math.Abs(rect[3]/scale-780)>2) return false;
        var point=new IntPtr((int)(1128*scale)+((int)(39*scale)<<16));
        foreach (uint message in new uint[]{512,513,512,514}) {
            if(!PostMessageW(h,message,new IntPtr(message==513?1:0),point)) return false;
        }
        return true;
    }
    // Отдельно проверяем боковое меню, заголовок и текст в рабочей области.
    // Заливка окна одним цветом или один логотип не засчитываются.
    public static int Read(IntPtr h) {
        var rect=new int[4];
        if(!GetClientRect(h,rect) || rect[2]<600 || rect[3]<400) return 0;
        int w=rect[2],height=rect[3];
        IntPtr bits,dc=CreateCompatibleDC(IntPtr.Zero);
        int[] info={40,w,-height,0x200001,0,0,0,0,0,0,0};
        IntPtr img=CreateDIBSection(dc,info,0,out bits,IntPtr.Zero,0);
        IntPtr old=SelectObject(dc,img);
        try {
            if(img==IntPtr.Zero || !PrintWindow(h,dc,3)) return 0;
            int nav=0,top=0,body=0,dark=0,light=0,count=0;
            for(int y=3;y<height;y+=5) for(int x=3;x<w;x+=5) {
                int rgb=Marshal.ReadInt32(bits,(y*w+x)*4);
                int sum=(rgb&255)+((rgb>>8)&255)+((rgb>>16)&255);
                count++;
                if(sum<175) dark++;
                if(sum>650) light++;
                if(sum<375) continue;
                if(x<w/6) nav++;
                else if(y<height/9) top++;
                else body++;
            }
            if(light>count/2 && dark>30) return 2;
            if(dark>count/2 && nav>=18 && top>=35 && body>=55) return 1;
            return 0;
        } finally {
            SelectObject(dc,old);
            DeleteObject(img);
            DeleteDC(dc);
        }
    }
}
'@
function Measure-FirstFrame([string]$Version, [int]$Index) {
    $dir=New-Item -ItemType Directory -Path (Join-Path $base.FullName $Index)
    $file=Join-Path $dir.FullName 'R2W.exe'
    Copy-Item -LiteralPath $files[$Version] -Destination $file
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $app=Start-Process $file -WindowStyle Hidden -WorkingDirectory $dir.FullName -PassThru
    try {
        do {
            $h=[PanelFrame]::Find($app.Id)
            if ($app.HasExited -or $clock.ElapsedMilliseconds -gt 15000) {throw 'Нет окна'}
            if (!$h.ToInt64()) {Start-Sleep -Milliseconds 10}
        } until ($h.ToInt64())
        $window=$clock.ElapsedMilliseconds
        $samples=0
        while ([PanelFrame]::Read($h) -ne 1) {
            $samples++
            if ($app.HasExited -or $clock.ElapsedMilliseconds -gt 15000) {throw "Нет кадра обзора $Version"}
            Start-Sleep -Milliseconds 16
        }
        $paint=$clock.ElapsedMilliseconds
        $response=$null
        if ($Version -eq 'current') {
            $clock.Restart()
            if (![PanelFrame]::Light($h)) {throw 'Для проверки отклика требуется штатный размер окна'}
            while ([PanelFrame]::Read($h) -ne 2) {
                if ($app.HasExited -or $clock.ElapsedMilliseconds -gt 3000) {throw 'Нет отклика на смену темы'}
                Start-Sleep -Milliseconds 10
            }
            $response=$clock.ElapsedMilliseconds
        }
        [ordered]@{version=$Version;sha256=(Get-FileHash $file).Hash;window_ms=$window;overview_ms=$paint;blank_samples=$samples;theme_ms=$response}
    } finally {
        if (!$app.HasExited) {
            $stop=Start-Process $file -WindowStyle Hidden -PassThru -ArgumentList --shutdown-ui
            if (!$stop.WaitForExit(15000) -or !$app.WaitForExit(15000) -or $app.ExitCode) {throw 'Ошибка выхода'}
        }
        $app.Dispose()
    }
}
[void][PanelFrame]::Find(0)
$runs=@()
foreach ($v in 'previous','current','current','previous','current','previous','previous','current') {
    $runs+=Measure-FirstFrame $v $runs.Count
    Write-Host $v $runs[-1].window_ms $runs[-1].overview_ms $runs[-1].theme_ms
    [ordered]@{os=[Environment]::OSVersion.Version.ToString();runs=$runs} | ConvertTo-Json -Depth 4 | Set-Content $Report -Encoding utf8NoBOM
    Start-Sleep -Milliseconds 750
}
