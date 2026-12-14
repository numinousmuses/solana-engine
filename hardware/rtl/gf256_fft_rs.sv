// ============================================================================
// hardware/rtl/gf256_fft_rs.sv — Synthesizable 128-Bit GF(2^8) RS FFT Butterfly
// ============================================================================
// TEACHING NOTE (Line-Rate 400 Gbps FPGA Reed-Solomon Erasure Coding):
// Solana's Reed-Solomon code uses GF(2^8) with primitive polynomial:
//     p(x) = x^8 + x^4 + x^3 + x^2 + 1  (0x11D)
//
// In hardware (FPGA LUTs / ASIC gates), GF(2^8) multiplication needs NO lookup
// tables and NO shuffles: it is a tiny 2-level XOR tree (~45 6-input LUTs per
// byte!). Replicating 16 multipliers in parallel yields a 128-bit single-cycle
// registered Additive FFT butterfly:
//   - Forward (`inv_mode == 0`): A' = A ^ (w * B);  B' = A' ^ B
//   - Inverse (`inv_mode == 1`): B' = A ^ B;        A' = A ^ (w * B')
//
// At 312.5 MHz on an Alveo U250 / AWS F2 FPGA, a single 128-bit butterfly lane
// sustains 40 Gbps; 10 parallel lanes saturate 400 Gbps Ethernet at wire speed!
// ============================================================================

`timescale 1ns/1ps

module gf256_mul (
    input  logic [7:0] a,
    input  logic [7:0] b,
    output logic [7:0] p
);
    // Combinational Russian-peasant multiplication modulo 0x11D
    logic [7:0] acc;
    logic [7:0] aa;
    integer i;
    always_comb begin
        acc = 8'h00;
        aa  = a;
        for (i = 0; i < 8; i = i + 1) begin
            if (b[i]) acc = acc ^ aa;
            if (aa[7]) aa = {aa[6:0], 1'b0} ^ 8'h1D;
            else       aa = {aa[6:0], 1'b0};
        end
        p = acc;
    end
endmodule

module gf256_fft_butterfly_16b (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         valid_in,
    input  logic         inv_mode,   // 0 = Forward FFT, 1 = Inverse IFFT
    input  logic [7:0]   twiddle_w,
    input  logic [127:0] a_in,
    input  logic [127:0] b_in,
    output logic         valid_out,
    output logic [127:0] a_out,
    output logic [127:0] b_out
);
    logic [127:0] a_comb;
    logic [127:0] b_comb;

    genvar lane;
    generate
        for (lane = 0; lane < 16; lane = lane + 1) begin : gen_lane
            logic [7:0] a_byte, b_byte;
            logic [7:0] mul_in, mul_out;
            logic [7:0] nb_inv, na_fwd;

            assign a_byte = a_in[lane*8 +: 8];
            assign b_byte = b_in[lane*8 +: 8];
            assign nb_inv = a_byte ^ b_byte;

            // Share a single GF(2^8) multiplier per byte lane for BOTH Forward & Inverse!
            assign mul_in = inv_mode ? nb_inv : b_byte;

            gf256_mul u_mul (
                .a(mul_in),
                .b(twiddle_w),
                .p(mul_out)
            );

            assign na_fwd = a_byte ^ mul_out;
            assign a_comb[lane*8 +: 8] = na_fwd;
            assign b_comb[lane*8 +: 8] = inv_mode ? nb_inv : (na_fwd ^ b_byte);
        end
    endgenerate

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            valid_out <= 1'b0;
            a_out     <= 128'd0;
            b_out     <= 128'd0;
        end else begin
            valid_out <= valid_in;
            a_out     <= a_comb;
            b_out     <= b_comb;
        end
    end
endmodule
