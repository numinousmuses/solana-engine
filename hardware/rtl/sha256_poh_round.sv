// ============================================================================
// hardware/rtl/sha256_poh_round.sv — Synthesizable FIPS 180-4 SHA-256 PoH Core
// ============================================================================
// TEACHING NOTE (FPGA Hardware SHA-256 Proof-of-History Engine):
// Computes one exact FIPS 180-4 SHA-256 512-bit block compression in 64 clock
// cycles (1 round/cycle, low-area iterative core — easily unrolled 64-deep for
// 1 full Merkle/batch hash per clock cycle on FPGA!).
// Verified cycle-accurately in Verilator against `solana::crypto::Sha256`.
// ============================================================================

`timescale 1ns/1ps

module sha256_poh_core (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         start,
    input  logic [511:0] block_in,   // Big-endian 64-byte padded SHA-256 block
    output logic         done,
    output logic [255:0] digest_out  // Big-endian 32-byte SHA-256 digest
);
    localparam logic [31:0] H0 = 32'h6a09e667;
    localparam logic [31:0] H1 = 32'hbb67ae85;
    localparam logic [31:0] H2 = 32'h3c6ef372;
    localparam logic [31:0] H3 = 32'ha54ff53a;
    localparam logic [31:0] H4 = 32'h510e527f;
    localparam logic [31:0] H5 = 32'h9b05688c;
    localparam logic [31:0] H6 = 32'h1f83d9ab;
    localparam logic [31:0] H7 = 32'h5be0cd19;

    function automatic logic [31:0] k_rom(input logic [5:0] idx);
        case (idx)
            6'd0:  k_rom = 32'h428a2f98; 6'd1:  k_rom = 32'h71374491;
            6'd2:  k_rom = 32'hb5c0fbcf; 6'd3:  k_rom = 32'he9b5dba5;
            6'd4:  k_rom = 32'h3956c25b; 6'd5:  k_rom = 32'h59f111f1;
            6'd6:  k_rom = 32'h923f82a4; 6'd7:  k_rom = 32'hab1c5ed5;
            6'd8:  k_rom = 32'hd807aa98; 6'd9:  k_rom = 32'h12835b01;
            6'd10: k_rom = 32'h243185be; 6'd11: k_rom = 32'h550c7dc3;
            6'd12: k_rom = 32'h72be5d74; 6'd13: k_rom = 32'h80deb1fe;
            6'd14: k_rom = 32'h9bdc06a7; 6'd15: k_rom = 32'hc19bf174;
            6'd16: k_rom = 32'he49b69c1; 6'd17: k_rom = 32'hefbe4786;
            6'd18: k_rom = 32'h0fc19dc6; 6'd19: k_rom = 32'h240ca1cc;
            6'd20: k_rom = 32'h2de92c6f; 6'd21: k_rom = 32'h4a7484aa;
            6'd22: k_rom = 32'h5cb0a9dc; 6'd23: k_rom = 32'h76f988da;
            6'd24: k_rom = 32'h983e5152; 6'd25: k_rom = 32'ha831c66d;
            6'd26: k_rom = 32'hb00327c8; 6'd27: k_rom = 32'hbf597fc7;
            6'd28: k_rom = 32'hc6e00bf3; 6'd29: k_rom = 32'hd5a79147;
            6'd30: k_rom = 32'h06ca6351; 6'd31: k_rom = 32'h14292967;
            6'd32: k_rom = 32'h27b70a85; 6'd33: k_rom = 32'h2e1b2138;
            6'd34: k_rom = 32'h4d2c6dfc; 6'd35: k_rom = 32'h53380d13;
            6'd36: k_rom = 32'h650a7354; 6'd37: k_rom = 32'h766a0abb;
            6'd38: k_rom = 32'h81c2c92e; 6'd39: k_rom = 32'h92722c85;
            6'd40: k_rom = 32'ha2bfe8a1; 6'd41: k_rom = 32'ha81a664b;
            6'd42: k_rom = 32'hc24b8b70; 6'd43: k_rom = 32'hc76c51a3;
            6'd44: k_rom = 32'hd192e819; 6'd45: k_rom = 32'hd6990624;
            6'd46: k_rom = 32'hf40e3585; 6'd47: k_rom = 32'h106aa070;
            6'd48: k_rom = 32'h19a4c116; 6'd49: k_rom = 32'h1e376c08;
            6'd50: k_rom = 32'h2748774c; 6'd51: k_rom = 32'h34b0bcb5;
            6'd52: k_rom = 32'h391c0cb3; 6'd53: k_rom = 32'h4ed8aa4a;
            6'd54: k_rom = 32'h5b9cca4f; 6'd55: k_rom = 32'h682e6ff3;
            6'd56: k_rom = 32'h748f82ee; 6'd57: k_rom = 32'h78a5636f;
            6'd58: k_rom = 32'h84c87814; 6'd59: k_rom = 32'h8cc70208;
            6'd60: k_rom = 32'h90befffa; 6'd61: k_rom = 32'ha4506ceb;
            6'd62: k_rom = 32'hbef9a3f7; 6'd63: k_rom = 32'hc67178f2;
        endcase
    endfunction

    function automatic logic [31:0] rotr32(input logic [31:0] x, input int n);
        rotr32 = (x >> n) | (x << (32 - n));
    endfunction

    logic        busy;
    logic [5:0]  rnd;
    logic [31:0] a, b, c, d, e, f, g, h;
    logic [31:0] w [0:15];

    logic [31:0] s0, s1, ch, maj, t1, t2;
    logic [31:0] w_next, sig0, sig1;

    always_comb begin
        s1  = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        ch  = (e & f) ^ ((~e) & g);
        t1  = h + s1 + ch + k_rom(rnd) + w[0];
        s0  = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        maj = (a & b) ^ (a & c) ^ (b & c);
        t2  = s0 + maj;

        sig0   = rotr32(w[1], 7) ^ rotr32(w[1], 18) ^ (w[1] >> 3);
        sig1   = rotr32(w[14], 17) ^ rotr32(w[14], 19) ^ (w[14] >> 10);
        w_next = w[0] + sig0 + w[9] + sig1;
    end

    integer k;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy       <= 1'b0;
            done       <= 1'b0;
            rnd        <= 6'd0;
            digest_out <= 256'd0;
            a <= H0; b <= H1; c <= H2; d <= H3;
            e <= H4; f <= H5; g <= H6; h <= H7;
            for (k = 0; k < 16; k = k + 1) w[k] <= 32'd0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                busy <= 1'b1;
                rnd  <= 6'd0;
                a <= H0; b <= H1; c <= H2; d <= H3;
                e <= H4; f <= H5; g <= H6; h <= H7;
                for (k = 0; k < 16; k = k + 1) begin
                    w[k] <= block_in[511 - k*32 -: 32];
                end
            end else if (busy) begin
                // Shift 16-word message schedule window
                for (k = 0; k < 15; k = k + 1) w[k] <= w[k + 1];
                w[15] <= w_next;

                // Advance compression state
                h <= g;
                g <= f;
                f <= e;
                e <= d + t1;
                d <= c;
                c <= b;
                b <= a;
                a <= t1 + t2;

                if (rnd == 6'd63) begin
                    busy <= 1'b0;
                    done <= 1'b1;
                    digest_out <= {
                        H0 + (t1 + t2),
                        H1 + a,
                        H2 + b,
                        H3 + c,
                        H4 + (d + t1),
                        H5 + e,
                        H6 + f,
                        H7 + g
                    };
                end else begin
                    rnd <= rnd + 6'd1;
                end
            end
        end
    end
endmodule
