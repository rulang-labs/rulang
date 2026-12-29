# rulang 字节码解释器

此解释器使用 rulang 编写，读取 RUBC0001 文件并执行定长指令。基础值操作与标准库原语由宿主运行时提供。

在仓库根目录运行以下命令。

```powershell
cargo build --offline
New-Item -ItemType Directory -Force .ruc | Out-Null
.\target\debug\ruc.exe build bootstrap/vm/main.ru -o .ruc/vm.rubc
.\target\debug\ruc.exe build examples/minimal.ru -o .ruc/example.rubc
.\target\debug\ruc.exe run-bc .ruc/vm.rubc -- .ruc/example.rubc
```

也可以用解释器运行自编译器。

```powershell
.\target\debug\ruc.exe build bootstrap/stage1/main.ru -o .ruc/compiler.rubc
.\target\debug\ruc.exe run-bc .ruc/vm.rubc -- .ruc/compiler.rubc build examples/minimal.ru -o .ruc/result.rubc
```

目前支持全部 0–34 号指令、函数调用、全局初始化、容器、任务与通道。任务使用协作式调度，通道传递值快照，等待任务时合并其输出。定时休眠会让出执行权。其他宿主操作同步执行，任务不会在多个 CPU 核上并行运行。标准输入输出和文件等操作转交宿主原语。解释器运行速度低于 Rust VM。

运行 `cargo test --offline --test self_vm` 可验证输出对照，以及经解释器运行自编译器所得字节码与 Stage 0 一致。
