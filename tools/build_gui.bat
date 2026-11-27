@echo off
call "F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\Projects\decompiler
cmake --build build-gui --target re-gui
