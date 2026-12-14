use solana_sbpf::{
    assembler::assemble,
    create_vm, ebpf,
    memory_region::MemoryRegion,
    program::BuiltinProgram,
    test_utils::TestContextObject,
    verifier::RequisiteVerifier,
    vm::{CallFrame, Config, ExecutionMode},
};
use std::{sync::Arc, time::Instant};

fn run_workload(name: &str, asm: &str, init_amm: bool) {
    let config = Config::default();
    let max_depth = config.max_call_depth;
    let loader = Arc::new(BuiltinProgram::<TestContextObject>::new_loader(config));
    let mut executable = assemble::<TestContextObject>(asm, loader).expect("assemble failed");
    executable.verify::<RequisiteVerifier>().expect("verify failed");

    let mut input = vec![0u8; 4096];
    let prep = |inp: &mut [u8]| {
        if init_amm {
            inp[0..8].copy_from_slice(&100_000_000_000u64.to_le_bytes());
            inp[8..16].copy_from_slice(&100_000_000_000u64.to_le_bytes());
            inp[16..24].copy_from_slice(&10_000_000u64.to_le_bytes());
        }
    };
    prep(&mut input);

    let mut context = TestContextObject::new(10_000_000);
    let mem_region = MemoryRegion::new(input.as_mut_slice() as *mut [u8], ebpf::MM_INPUT_START);
    create_vm!(vm, &executable, &mut context, stack, heap, vec![mem_region]);
    let init_regs = vm.registers;
    let mut call_frames = vec![CallFrame::default(); max_depth];

    // Probe instruction count
    vm.registers = init_regs;
    vm.context().remaining = 10_000_000;
    let (ic, res) = vm.execute_program(&executable, &mut ExecutionMode::Interpreted, &mut call_frames);
    assert!(res.is_ok(), "{}: {:?}", name, res);

    // Warmup
    for _ in 0..2 {
        vm.registers = init_regs;
        vm.context().remaining = 10_000_000;
        let _ = vm.execute_program(&executable, &mut ExecutionMode::Interpreted, &mut call_frames);
    }

    // 11 timed trials
    let mut samples_ns = Vec::with_capacity(11);
    for _ in 0..11 {
        vm.registers = init_regs;
        vm.context().remaining = 10_000_000;
        let t0 = Instant::now();
        let (_, r) = vm.execute_program(&executable, &mut ExecutionMode::Interpreted, &mut call_frames);
        let dt = t0.elapsed().as_nanos() as f64;
        assert!(r.is_ok());
        samples_ns.push(dt);
    }
    samples_ns.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med_ns = samples_ns[5];
    let ns_per_insn = med_ns / (ic as f64);
    let mips = (ic as f64) * 1e3 / med_ns;
    println!(
        "Agave solana-sbpf [Interp] {:15} | {:7.2} ns/insn | {:9.2} MIPS | insns={} (n=11)",
        name, ns_per_insn, mips, ic
    );

    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        executable.jit_compile().expect("Agave x86_64 jit_compile failed");
        for _ in 0..2 {
            vm.registers = init_regs;
            vm.context().remaining = 10_000_000;
            let _ = vm.execute_program(&executable, &mut ExecutionMode::Compiled, &mut call_frames);
        }
        let mut jit_ns = Vec::with_capacity(11);
        for _ in 0..11 {
            vm.registers = init_regs;
            vm.context().remaining = 10_000_000;
            let t0 = Instant::now();
            let (_, r) = vm.execute_program(&executable, &mut ExecutionMode::Compiled, &mut call_frames);
            let dt = t0.elapsed().as_nanos() as f64;
            assert!(r.is_ok());
            jit_ns.push(dt);
        }
        jit_ns.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let jmed = jit_ns[5];
        println!(
            "Agave solana-sbpf [x64JIT] {:15} | {:7.2} ns/insn | {:9.2} MIPS | insns={} (n=11)",
            name,
            jmed / (ic as f64),
            (ic as f64) * 1e3 / jmed,
            ic
        );
    }
}

fn main() {
    println!("=== Competitor Baseline: Anza/Agave solana-sbpf (pinned 7f84f986) ===");

    run_workload(
        "ALU-Loop-10k",
        r#"
        mov64 r0, 1
        mov64 r2, 3
        mov64 r3, 10000
        jeq r3, 0, +7
        add64 r0, r2
        mul64 r2, 4
        xor64 r2, r0
        rsh64 r2, 1
        add64 r2, 7
        sub64 r3, 1
        ja -8
        exit
        "#,
        false,
    );

    run_workload(
        "AMM-Swap-1k",
        r#"
        mov64 r7, 1000
        jeq r7, 0, +19
        ldxdw r2, [r1+0]
        ldxdw r3, [r1+8]
        ldxdw r4, [r1+16]
        mul64 r4, 997
        mul64 r5, 1000
        mov64 r5, r2
        mul64 r5, 1000
        add64 r5, r4
        mov64 r6, r4
        mul64 r6, r3
        div64 r6, r5
        ldxdw r4, [r1+16]
        add64 r2, r4
        sub64 r3, r6
        stxdw [r1+0], r2
        stxdw [r1+8], r3
        add64 r0, r6
        sub64 r7, 1
        ja -20
        exit
        "#,
        true,
    );

    run_workload(
        "Heap-Scan-256",
        r#"
        mov64 r0, 0
        mov64 r6, 20
        jeq r6, 0, +13
        lddw r2, 0x400000000
        mov64 r3, 256
        jeq r3, 0, +7
        ldxdw r4, [r2+0]
        add64 r0, r4
        add64 r4, 1
        stxdw [r2+0], r4
        add64 r2, 8
        sub64 r3, 1
        ja -8
        sub64 r6, 1
        ja -14
        exit
        "#,
        false,
    );
}
