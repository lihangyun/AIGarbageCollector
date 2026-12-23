@echo off
chcp 65001 >nul
setlocal

echo ==============================================
echo   AIGarbageCollector 一键打包 Windows EXE
echo ==============================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未检测到 Python，请先安装 Python 3.10+ 并勾选 "Add Python to PATH"。
    pause
    exit /b 1
)

echo [1/3] 升级 pip 并安装依赖...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo [错误] 依赖安装失败，请检查网络连接。
    pause
    exit /b 1
)

echo [2/3] 运行单元测试...
python -m unittest discover -s tests -v
if errorlevel 1 (
    echo [错误] 单元测试未通过，已中止打包。
    pause
    exit /b 1
)

echo [3/3] 使用 PyInstaller 打包单文件无控制台 EXE...
python -m PyInstaller --noconfirm --clean --onefile --windowed --name AIGarbageCollector --hidden-import send2trash main.py
if errorlevel 1 (
    echo [错误] PyInstaller 打包失败。
    pause
    exit /b 1
)

echo.
echo [完成] 生成文件位于：dist\AIGarbageCollector.exe
echo.
pause
