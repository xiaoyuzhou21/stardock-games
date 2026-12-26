# 折星数独（官方旗舰级精选）

源码即交付物：`index.html` 单文件零外链，`manifest.json` + `icon.svg`
打包为 `packages/star-sudoku.stardock`（确定性打包，见
`tools/build-star-sudoku.py`）。每日题与三档难度均由种子生成并经
回溯计数校验唯一解；进度与最佳成绩只存本机（storage 权限），
无 network 权限，离线可玩。中文默认可切英文，液态玻璃、安全区、
深浅色、减动效适配。

重建与自测：

```sh
python3 tools/build-star-sudoku.py
node tools/test-star-sudoku.mjs
python3 tools/validate.py
```
