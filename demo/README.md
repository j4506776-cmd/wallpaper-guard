# demo：合成测试样本

这里是一套**惰性**的 Wallpaper Engine 工坊目录，用来演示报告效果和跑通扫描流程，
**不含任何可运行的恶意代码**：

- `1003/index.html` 里的 PowerShell/Base64 只是文本，不会执行；
- `1004/wallpaper.exe` 是 3 KB 的占位 PE（只有合法文件头和填充，没有代码），
  用来验证 PE 解析和 overlay 夹带检测；
- `1005/movie.mp4` 同样是占位 PE，用来演示“扩展名伪装”；
- 其余文件是随机字节、空 JSON 和占位图片。

可以安全地整个删除；重新生成运行：

```bat
py -3 -c "from pathlib import Path; from tests.samples import build_samples; build_samples(Path('demo/steamapps/workshop/content/431960'))"
```
