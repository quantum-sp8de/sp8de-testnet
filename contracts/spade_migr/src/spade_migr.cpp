#include <spade_migr/spade_migr.hpp>
#include <spade_migr/keccak256.hpp>
#include <spade_migr/secp256k1.hpp>

#include <eosio/datastream.hpp>
#include <eosio/transaction.hpp>

namespace spade_migr {

namespace {

std::string bytes_to_lower_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX_LUT[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = HEX_LUT[(data[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = HEX_LUT[data[i] & 0x0FU];
    }
    return out;
}

bool is_all_zero(const uint8_t* data, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        acc |= data[i];
    }
    return acc == 0U;
}

eosio::checksum256 pad_eth_holder_key(const eosio::checksum160& holder) {
    std::array<uint8_t, 32> key_bytes = {0};
    auto raw = holder.extract_as_byte_array();
    std::memcpy(key_bytes.data(), raw.data(), 20);
    return eosio::checksum256(key_bytes);
}

eosio::checksum256 compute_burn_receipt_hash(
    const eosio::checksum256& eth_tx_hash,
    uint32_t                  log_index
) {
    static constexpr char TAG[] = "SP8DE_ETH_BURN_V1"; // 17 bytes
    uint8_t buf[17U + 32U + 4U] = {0};
    std::memcpy(buf, TAG, 17U);
    const auto tx_arr = eth_tx_hash.extract_as_byte_array();
    std::memcpy(buf + 17U, tx_arr.data(), 32U);
    buf[49U] = static_cast<uint8_t>(log_index & 0xFFU);
    buf[50U] = static_cast<uint8_t>((log_index >> 8U) & 0xFFU);
    buf[51U] = static_cast<uint8_t>((log_index >> 16U) & 0xFFU);
    buf[52U] = static_cast<uint8_t>((log_index >> 24U) & 0xFFU);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

void verify_eth_sig_and_merkle_proof(
    const std::string&                     msg,
    const std::array<uint8_t, 20>&         holder_bytes,
    uint64_t                               merkle_amt_u64,
    const std::vector<eosio::checksum256>& merkle_proof,
    const eosio::checksum256&              expected_merkle_root,
    const eosio::signature&                eth_sig
) {
    const std::string eip191_payload =
        std::string("\x19" "Ethereum Signed Message:\n") + std::to_string(msg.size()) + msg;

    const eosio::checksum256 eip191_digest = crypto::keccak256(
        reinterpret_cast<const uint8_t*>(eip191_payload.data()),
        eip191_payload.size()
    );

    const std::vector<char> packed_sig = eosio::pack(eth_sig);
    eosio::check(
        packed_sig.size() == 66 && static_cast<uint8_t>(packed_sig[0]) == 0x00U,
        "expected K1 signature"
    );
    crypto::check_canonical_eip2_k1_sig(reinterpret_cast<const uint8_t*>(packed_sig.data() + 1));

    const eosio::public_key recovered_pub = eosio::recover_key(eip191_digest, eth_sig);
    const std::vector<char> packed_pub = eosio::pack(recovered_pub);
    eosio::check(
        packed_pub.size() == 34 && static_cast<uint8_t>(packed_pub[0]) == 0x00U,
        "expected K1 public key"
    );

    const std::array<uint8_t, 64> uncompressed_xy = crypto::decompress_secp256k1_pubkey(
        reinterpret_cast<const uint8_t*>(packed_pub.data() + 1)
    );
    const std::array<uint8_t, 32> pub_hash = crypto::keccak256_bytes(
        uncompressed_xy.data(),
        uncompressed_xy.size()
    );
    eosio::check(
        std::memcmp(pub_hash.data() + 12, holder_bytes.data(), 20) == 0,
        "ETH signature does not match eth_holder"
    );

    uint8_t leaf_packed[52] = {0};
    std::memcpy(leaf_packed, holder_bytes.data(), 20);
    for (int i = 0; i < 8; ++i) {
        leaf_packed[44 + i] = static_cast<uint8_t>((merkle_amt_u64 >> ((7 - i) * 8)) & 0xFFULL);
    }

    std::array<uint8_t, 32> node = crypto::keccak256_bytes(leaf_packed, sizeof(leaf_packed));
    uint8_t pair_buf[64];
    for (const auto& sib_chk : merkle_proof) {
        const auto sib = sib_chk.extract_as_byte_array();
        if (std::memcmp(node.data(), sib.data(), 32) <= 0) {
            std::memcpy(pair_buf, node.data(), 32);
            std::memcpy(pair_buf + 32, sib.data(), 32);
        } else {
            std::memcpy(pair_buf, sib.data(), 32);
            std::memcpy(pair_buf + 32, node.data(), 32);
        }
        node = crypto::keccak256_bytes(pair_buf, sizeof(pair_buf));
    }

    const auto expected_root = expected_merkle_root.extract_as_byte_array();
    eosio::check(
        std::memcmp(node.data(), expected_root.data(), 32) == 0,
        "invalid merkle proof"
    );
}

eosio::checksum256 compute_trx_context_hash(
    eosio::name account,
    const std::array<uint8_t, 20>& holder_bytes,
    uint64_t claim_id
) {
    uint8_t buf[52] = {0};
    const uint32_t bnum = eosio::tapos_block_num();
    const uint32_t bprf = eosio::tapos_block_prefix();
    const uint64_t tsec = eosio::current_time_point().sec_since_epoch();
    const uint64_t acct = account.value;
    std::memcpy(buf + 0,  &bnum, 4);
    std::memcpy(buf + 4,  &bprf, 4);
    std::memcpy(buf + 8,  &tsec, 8);
    std::memcpy(buf + 16, &acct, 8);
    std::memcpy(buf + 24, &claim_id, 8);
    std::memcpy(buf + 32, holder_bytes.data(), 20);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

void check_unreserved_spax_backing(
    eosio::name self_acct,
    const spade_migr_contract::migration_config& cfg,
    int64_t     required_unreserved_spax
) {
    int64_t merkle_reserved = 0LL;
    if (cfg.merkle_total_supply.amount > cfg.claimed_supply.amount) {
        merkle_reserved = cfg.merkle_total_supply.amount - cfg.claimed_supply.amount;
    }

    eosio_token::accounts accts_tbl(cfg.token_contract, self_acct.value);
    auto bal_itr = accts_tbl.find(SPAX_SYMBOL.code().raw());
    eosio::check(bal_itr != accts_tbl.end(), "spade.migr SPAX conversion reserve not funded");
    eosio::check(bal_itr->balance.symbol == SPAX_SYMBOL, "unexpected SPAX precision");
    eosio::check(
        bal_itr->balance.amount >= merkle_reserved &&
            bal_itr->balance.amount - merkle_reserved >= required_unreserved_spax,
        "insufficient unreserved SPAX balance for 1:1 SPX conversion"
    );
}

void execute_spx_to_spax_payout(
    eosio::name self_acct,
    const spade_migr_contract::migration_config& cfg,
    eosio::name beneficiary,
    int64_t     amt,
    int64_t     remaining_pending_spx
) {
    eosio::check(amt > 0LL, "conversion amount must be positive");
    eosio::check(eosio::is_account(beneficiary), "destination account does not exist");
    eosio::check(
        remaining_pending_spx >= 0LL && remaining_pending_spx <= MAX_SPX_ATOMIC_UNITS - amt,
        "pending SPX reserve overflow"
    );
    check_unreserved_spax_backing(self_acct, cfg, remaining_pending_spx + amt);

    const eosio::asset spx_qty(amt, SPX_SYMBOL);
    const eosio::asset spax_qty(amt, SPAX_SYMBOL);

    eosio::action(
        eosio::permission_level{self_acct, "active"_n},
        cfg.token_contract,
        "retire"_n,
        std::make_tuple(spx_qty, std::string("spade.migr 1:1 SPX->SPAX retirement"))
    ).send();

    eosio::action(
        eosio::permission_level{self_acct, "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(self_acct, beneficiary, spax_qty, std::string("spade.migr 1:1 SPX->SPAX conversion"))
    ).send();

    spade_migr_contract::evconvertspx_action ev(self_acct, {self_acct, "active"_n});
    ev.send(beneficiary, spax_qty);
}

} // namespace

void spade_migr_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    config_singleton config_tbl(get_self(), get_self().value);
    const auto cfg = config_tbl.get_or_default(migration_config{});
    eosio::check(get_first_receiver() == cfg.token_contract, "unexpected token contract");
    eosio::check(memo.size() <= 256U, "memo exceeds 256 bytes");
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "transfer quantity must be positive");

    if (quantity.symbol == SPAX_SYMBOL) {
        eosio::check(
            memo == "fund_spax_escrow" || memo == "escrow" || memo == "convert_reserve",
            "expected SPAX funding memo fund_spax_escrow, escrow, or convert_reserve"
        );
        return;
    }

    eosio::check(quantity.symbol == SPX_SYMBOL, "only 4,SPX or 4,SPAX transfers accepted");
    eosio::check(!cfg.paused, "migration contract is paused");

    eosio::name beneficiary = from;
    auto parse_beneficiary = [&](size_t prefix_len) -> eosio::name {
        eosio::check(memo.size() > prefix_len, "missing beneficiary account after colon");
        const std::string sub = memo.substr(prefix_len);
        eosio::check(!sub.empty() && sub.size() <= 12U, "invalid beneficiary account in memo");
        const eosio::name ben(sub);
        eosio::check(ben != eosio::name{} && eosio::is_account(ben), "beneficiary account does not exist");
        return ben;
    };

    if (memo == "deposit_spx" || memo.rfind("deposit_spx:", 0U) == 0U) {
        if (memo.rfind("deposit_spx:", 0U) == 0U) {
            beneficiary = parse_beneficiary(12U);
        }
        migrdepmeta_singleton md_tbl(get_self(), get_self().value);
        auto md = md_tbl.get_or_default(migr_deposit_meta_row{});
        eosio::check(
            md.total_pending_spx >= 0LL && md.total_pending_spx <= MAX_SPX_ATOMIC_UNITS - quantity.amount,
            "total_pending_spx overflow"
        );
        check_unreserved_spax_backing(get_self(), cfg, md.total_pending_spx + quantity.amount);
        md.total_pending_spx += quantity.amount;
        md_tbl.set(md, get_self());

        spxdeposits_table deps(get_self(), get_self().value);
        auto d_it = deps.find(beneficiary.value);
        if (d_it == deps.end()) {
            deps.emplace(get_self(), [&](auto& row) {
                row.owner             = beneficiary;
                row.pending_spx_units = quantity.amount;
            });
        } else {
            eosio::check(
                d_it->pending_spx_units <= MAX_SPAX_ATOMIC_UNITS - quantity.amount,
                "spxdeposits overflow"
            );
            deps.modify(d_it, eosio::same_payer, [&](auto& row) {
                row.pending_spx_units += quantity.amount;
            });
        }
        return;
    }

    if (memo.rfind("convertspx:", 0U) == 0U) {
        beneficiary = parse_beneficiary(11U);
    } else {
        eosio::check(
            memo.empty() || memo == "convertspx" || memo == "convert",
            "expected memo convertspx, convert, or deposit_spx"
        );
    }

    migrdepmeta_singleton md_tbl(get_self(), get_self().value);
    const auto md = md_tbl.get_or_default(migr_deposit_meta_row{});
    execute_spx_to_spax_payout(get_self(), cfg, beneficiary, quantity.amount, md.total_pending_spx);
}

void spade_migr_contract::init(
    uint64_t           eth_snapshot_block,
    eosio::checksum160 spx_erc20_contract,
    eosio::checksum256 merkle_root,
    eosio::asset       merkle_total_supply,
    uint64_t           total_leaf_count,
    eosio::checksum256 chain_id,
    bool               lock_root
) {
    config_singleton config_tbl(get_self(), get_self().value);
    auto cfg = config_tbl.get_or_default(migration_config{});

    require_auth(cfg.admin_account);
    eosio::check(!cfg.root_locked, "migration merkle root is permanently locked");
    eosio::check(eth_snapshot_block > 0, "eth_snapshot_block must be positive");
    eosio::check(total_leaf_count > 0, "total_leaf_count must be positive");

    const auto token_addr_bytes = spx_erc20_contract.extract_as_byte_array();
    const auto root_bytes       = merkle_root.extract_as_byte_array();
    const auto chain_bytes      = chain_id.extract_as_byte_array();
    eosio::check(!is_all_zero(token_addr_bytes.data(), 20), "spx_erc20_contract cannot be zero");
    eosio::check(!is_all_zero(root_bytes.data(), 32), "merkle_root cannot be zero");
    eosio::check(!is_all_zero(chain_bytes.data(), 32), "chain_id cannot be zero");

    eosio::check(
        merkle_total_supply.is_valid() &&
        merkle_total_supply.symbol == SPAX_SYMBOL &&
        merkle_total_supply.amount > 0 &&
        merkle_total_supply.amount <= MAX_SPX_ATOMIC_UNITS,
        "invalid SPAX merkle_total_supply"
    );

    eosio_token::stats stat_tbl(cfg.token_contract, SPAX_SYMBOL.code().raw());
    auto st_itr = stat_tbl.find(SPAX_SYMBOL.code().raw());
    eosio::check(st_itr != stat_tbl.end(), "SPAX token stats not initialized on eosio.token");
    eosio::check(st_itr->max_supply.symbol == SPAX_SYMBOL, "unexpected SPAX precision");
    eosio::check(st_itr->max_supply.amount == MAX_SPX_ATOMIC_UNITS, "SPAX max_supply must equal 8888888888.0000 SPAX");
    eosio::check(st_itr->supply.amount <= MAX_SPX_ATOMIC_UNITS, "SPAX circulating supply exceeds ceiling");
    eosio::check(st_itr->issuer != get_self(), "migration contract must not hold mint authority");

    eosio_token::accounts accts_tbl(cfg.token_contract, get_self().value);
    auto bal_itr = accts_tbl.find(SPAX_SYMBOL.code().raw());
    eosio::check(bal_itr != accts_tbl.end(), "migration SPAX escrow balance not funded");
    eosio::check(
        bal_itr->balance >= merkle_total_supply,
        "SPAX escrow balance must cover merkle_total_supply"
    );

    cfg.eth_snapshot_block  = eth_snapshot_block;
    cfg.spx_erc20_contract  = spx_erc20_contract;
    cfg.merkle_root         = merkle_root;
    cfg.merkle_total_supply = merkle_total_supply;
    cfg.total_leaf_count    = total_leaf_count;
    cfg.chain_id            = chain_id;
    if (lock_root) {
        cfg.root_locked = true;
    }

    config_tbl.set(cfg, get_self());
}

void spade_migr_contract::initroot(
    uint64_t           eth_snapshot_block,
    eosio::checksum160 spx_erc20_contract,
    eosio::checksum256 merkle_root,
    eosio::asset       merkle_total_supply,
    uint64_t           total_leaf_count,
    eosio::checksum256 chain_id
) {
    config_singleton config_tbl(get_self(), get_self().value);
    const auto cfg = config_tbl.get_or_default(migration_config{});
    require_auth(cfg.admin_account);
    init(
        eth_snapshot_block,
        spx_erc20_contract,
        merkle_root,
        merkle_total_supply,
        total_leaf_count,
        chain_id,
        false
    );
}

void spade_migr_contract::lockroot() {
    config_singleton config_tbl(get_self(), get_self().value);
    eosio::check(config_tbl.exists(), "migration contract not initialized");
    auto cfg = config_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(!cfg.root_locked, "migration merkle root is permanently locked");
    const auto root_bytes = cfg.merkle_root.extract_as_byte_array();
    eosio::check(!is_all_zero(root_bytes.data(), 32), "merkle_root cannot be zero");
    eosio::check(cfg.total_leaf_count > 0, "total_leaf_count must be positive");
    cfg.root_locked = true;
    config_tbl.set(cfg, get_self());
}

void spade_migr_contract::pause(bool paused) {
    config_singleton config_tbl(get_self(), get_self().value);
    eosio::check(config_tbl.exists(), "migration contract not initialized");
    auto cfg = config_tbl.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    config_tbl.set(cfg, get_self());
}

void spade_migr_contract::setpause(bool paused) {
    config_singleton config_tbl(get_self(), get_self().value);
    eosio::check(config_tbl.exists(), "migration contract not initialized");
    auto cfg = config_tbl.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    config_tbl.set(cfg, get_self());
}

void spade_migr_contract::claim(
    eosio::name                     account,
    eosio::checksum160              eth_holder,
    eosio::asset                    balance,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                eth_sig
) {
    config_singleton config_tbl(get_self(), get_self().value);
    eosio::check(config_tbl.exists(), "migration not active");
    auto cfg = config_tbl.get();
    eosio::check(cfg.root_locked && !cfg.paused, "migration not active");
    eosio::check(!cfg.require_burn_signal, "require_burn_signal active: use claimtranche with attested burn");
    eosio::check(eosio::is_account(account), "destination account does not exist");
    eosio::check(account != get_self(), "cannot claim back into migration escrow");
    eosio::check(
        balance.is_valid() && balance.symbol == SPAX_SYMBOL && balance.amount > 0,
        "invalid SPAX asset"
    );
    eosio::check(merkle_proof.size() <= MAX_MERKLE_PROOF_DEPTH, "proof exceeds max depth");

    const auto holder_bytes = eth_holder.extract_as_byte_array();
    eosio::check(!is_all_zero(holder_bytes.data(), 20), "invalid zero eth_holder");

    claims_table claims(get_self(), get_self().value);
    auto holder_idx = claims.get_index<"byholder"_n>();
    const eosio::checksum256 lookup_key = pad_eth_holder_key(eth_holder);
    eosio::check(holder_idx.find(lookup_key) == holder_idx.end(), "eth_holder has already claimed");

    holderburns_table hburns(get_self(), get_self().value);
    auto hb_idx = hburns.get_index<"byholder"_n>();
    auto hb_it = hb_idx.find(lookup_key);
    eosio::check(
        hb_it == hb_idx.end() || hb_it->cumulative_claimed_units == 0LL,
        "eth_holder already initiated tranche claiming"
    );

    const auto chain_bytes = cfg.chain_id.extract_as_byte_array();
    const std::string msg =
        "SP8DE SPAX Migration Claim\n"
        "Chain ID: " + bytes_to_lower_hex(chain_bytes.data(), 32) + "\n"
        "Contract: " + get_self().to_string() + "\n"
        "Snapshot Block: " + std::to_string(cfg.eth_snapshot_block) + "\n"
        "ETH Holder: 0x" + bytes_to_lower_hex(holder_bytes.data(), 20) + "\n"
        "SP8DE Account: " + account.to_string() + "\n"
        "Amount: " + balance.to_string();

    verify_eth_sig_and_merkle_proof(
        msg,
        holder_bytes,
        static_cast<uint64_t>(balance.amount),
        merkle_proof,
        cfg.merkle_root,
        eth_sig
    );

    eosio::check(cfg.claimed_count < cfg.total_leaf_count, "leaf count cap reached");
    eosio::check(
        balance.amount <= MAX_SPX_ATOMIC_UNITS - cfg.claimed_supply.amount,
        "supply invariant violation"
    );
    const eosio::asset new_claimed_supply = cfg.claimed_supply + balance;
    eosio::check(
        new_claimed_supply <= cfg.merkle_total_supply &&
        new_claimed_supply.amount <= MAX_SPX_ATOMIC_UNITS,
        "supply invariant violation"
    );

    const uint64_t claim_id = claims.available_primary_key();
    cfg.claimed_supply = new_claimed_supply;
    cfg.claimed_count += 1;
    config_tbl.set(cfg, get_self());

    claims.emplace(get_self(), [&](auto& row) {
        row.id               = claim_id;
        row.eth_holder       = eth_holder;
        row.eos_account      = account;
        row.amount           = balance;
        row.claimed_at       = eosio::time_point_sec(eosio::current_time_point());
        row.trx_context_hash = compute_trx_context_hash(account, holder_bytes, claim_id);
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), account, balance, std::string("SPAX 1:1 migration claim"))
    ).send();

    evclaimed_action ev(get_self(), {get_self(), "active"_n});
    ev.send(account, eth_holder, balance, cfg.claimed_supply, claim_id);
}

void spade_migr_contract::setburncfg(
    bool                     require_burn_signal,
    uint8_t                  threshold,
    std::vector<eosio::name> oracles
) {
    config_singleton config_tbl(get_self(), get_self().value);
    auto cfg = config_tbl.get_or_default(migration_config{});
    require_auth(cfg.admin_account);

    if (cfg.root_locked && cfg.require_burn_signal) {
        eosio::check(require_burn_signal, "cannot disable require_burn_signal once root is locked");
    }
    if (require_burn_signal || !oracles.empty()) {
        eosio::check(!oracles.empty() && oracles.size() <= 21U, "oracles count must be in [1..21]");
        eosio::check(threshold >= 1U && threshold <= static_cast<uint8_t>(oracles.size()), "invalid oracle threshold");
        for (size_t i = 0U; i < oracles.size(); ++i) {
            eosio::check(oracles[i] != eosio::name{} && eosio::is_account(oracles[i]), "invalid burn oracle account");
            if (i > 0U) {
                eosio::check(oracles[i - 1U] < oracles[i], "oracles must be strictly sorted and unique");
            }
        }
    }

    cfg.require_burn_signal = require_burn_signal;
    config_tbl.set(cfg, get_self());

    burnoracles_singleton bo_tbl(get_self(), get_self().value);
    burn_oracle_config boc{};
    boc.threshold = threshold;
    boc.oracles   = std::move(oracles);
    bo_tbl.set(boc, get_self());
}

void spade_migr_contract::attestburn(
    eosio::name        oracle,
    eosio::checksum256 eth_tx_hash,
    uint32_t           log_index,
    uint64_t           eth_block_num,
    eosio::checksum160 eth_holder,
    eosio::asset       burned_amount
) {
    require_auth(oracle);

    config_singleton config_tbl(get_self(), get_self().value);
    const auto cfg = config_tbl.get_or_default(migration_config{});
    eosio::check(!cfg.paused, "migration contract is paused");

    burnoracles_singleton bo_tbl(get_self(), get_self().value);
    eosio::check(bo_tbl.exists(), "burn oracles not configured");
    const auto boc = bo_tbl.get();
    eosio::check(boc.threshold >= 1U && !boc.oracles.empty(), "burn oracles empty");

    bool authorized = false;
    for (const auto& o : boc.oracles) {
        if (o == oracle) {
            authorized = true;
            break;
        }
    }
    eosio::check(authorized, "caller is not an authorized burn oracle");

    const auto tx_bytes = eth_tx_hash.extract_as_byte_array();
    const auto holder_bytes = eth_holder.extract_as_byte_array();
    eosio::check(!is_all_zero(tx_bytes.data(), 32), "eth_tx_hash cannot be zero");
    eosio::check(!is_all_zero(holder_bytes.data(), 20), "eth_holder cannot be zero");
    eosio::check(eth_block_num > 0ULL, "eth_block_num must be positive");
    eosio::check(
        burned_amount.is_valid() &&
        (burned_amount.symbol == SPAX_SYMBOL || burned_amount.symbol == SPX_SYMBOL) &&
        burned_amount.amount > 0LL &&
        burned_amount.amount <= MAX_SPAX_ATOMIC_UNITS,
        "invalid burned_amount"
    );

    const eosio::checksum256 receipt_key = compute_burn_receipt_hash(eth_tx_hash, log_index);
    burnvotes_table bvotes(get_self(), get_self().value);
    auto r_idx = bvotes.get_index<"byreceipt"_n>();
    auto v_it = r_idx.find(receipt_key);

    bool newly_finalized = false;
    if (v_it == r_idx.end()) {
        newly_finalized = (boc.threshold == 1U);
        bvotes.emplace(get_self(), [&](auto& row) {
            row.id               = bvotes.available_primary_key();
            row.receipt_hash     = receipt_key;
            row.eth_tx_hash      = eth_tx_hash;
            row.log_index        = log_index;
            row.eth_block_num    = eth_block_num;
            row.eth_holder       = eth_holder;
            row.burned_spx_units = burned_amount.amount;
            row.attestors        = {oracle};
            row.finalized        = newly_finalized;
        });
    } else {
        eosio::check(
            v_it->eth_tx_hash == eth_tx_hash &&
            v_it->log_index == log_index &&
            v_it->eth_block_num == eth_block_num &&
            v_it->eth_holder == eth_holder &&
            v_it->burned_spx_units == burned_amount.amount,
            "conflicting burn receipt parameters for (eth_tx_hash, log_index)"
        );
        for (const auto& prev : v_it->attestors) {
            eosio::check(prev != oracle, "duplicate oracle attestation on burn receipt");
        }
        const size_t next_cnt = v_it->attestors.size() + 1U;
        newly_finalized = (!v_it->finalized && next_cnt >= static_cast<size_t>(boc.threshold));
        r_idx.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.attestors.push_back(oracle);
            if (newly_finalized) {
                row.finalized = true;
            }
        });
    }

    if (newly_finalized) {
        holderburns_table hburns(get_self(), get_self().value);
        auto hb_idx = hburns.get_index<"byholder"_n>();
        const eosio::checksum256 hkey = pad_eth_holder_key(eth_holder);
        auto hb_it = hb_idx.find(hkey);
        if (hb_it == hb_idx.end()) {
            hburns.emplace(get_self(), [&](auto& row) {
                row.id                    = hburns.available_primary_key();
                row.eth_holder            = eth_holder;
                row.attested_burned_units = burned_amount.amount;
            });
        } else {
            eosio::check(
                hb_it->attested_burned_units <= MAX_SPAX_ATOMIC_UNITS - burned_amount.amount,
                "attested_burned_units overflow"
            );
            hb_idx.modify(hb_it, eosio::same_payer, [&](auto& row) {
                row.attested_burned_units += burned_amount.amount;
            });
        }
    }
}

void spade_migr_contract::claimtranche(
    eosio::name                     account,
    eosio::checksum160              eth_holder,
    eosio::asset                    merkle_allocation,
    eosio::asset                    tranche_amount,
    uint64_t                        expected_nonce,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                eth_sig
) {
    config_singleton config_tbl(get_self(), get_self().value);
    eosio::check(config_tbl.exists(), "migration not active");
    auto cfg = config_tbl.get();
    eosio::check(cfg.root_locked && !cfg.paused, "migration not active");
    eosio::check(eosio::is_account(account), "destination account does not exist");
    eosio::check(account != get_self(), "cannot claim back into migration escrow");
    eosio::check(
        merkle_allocation.is_valid() && merkle_allocation.symbol == SPAX_SYMBOL &&
        merkle_allocation.amount > 0LL && merkle_allocation.amount <= MAX_SPAX_ATOMIC_UNITS,
        "invalid merkle_allocation"
    );
    eosio::check(
        tranche_amount.is_valid() && tranche_amount.symbol == SPAX_SYMBOL &&
        tranche_amount.amount > 0LL && tranche_amount.amount <= merkle_allocation.amount,
        "invalid tranche_amount"
    );
    eosio::check(merkle_proof.size() <= MAX_MERKLE_PROOF_DEPTH, "proof exceeds max depth");

    const auto holder_bytes = eth_holder.extract_as_byte_array();
    eosio::check(!is_all_zero(holder_bytes.data(), 20), "invalid zero eth_holder");

    const eosio::checksum256 lookup_key = pad_eth_holder_key(eth_holder);
    claims_table claims(get_self(), get_self().value);
    holderburns_table hburns(get_self(), get_self().value);
    auto hb_idx = hburns.get_index<"byholder"_n>();
    auto hb_it = hb_idx.find(lookup_key);

    const int64_t prev_claimed = (hb_it != hb_idx.end()) ? hb_it->cumulative_claimed_units : 0LL;
    const uint64_t cur_nonce   = (hb_it != hb_idx.end()) ? hb_it->next_nonce : 0ULL;
    const int64_t attested_burn = (hb_it != hb_idx.end()) ? hb_it->attested_burned_units : 0LL;

    if (cur_nonce == 0ULL && prev_claimed == 0LL) {
        auto holder_idx = claims.get_index<"byholder"_n>();
        eosio::check(holder_idx.find(lookup_key) == holder_idx.end(), "eth_holder already completed full claim");
    }
    eosio::check(cur_nonce == expected_nonce, "claimtranche nonce mismatch");
    eosio::check(
        tranche_amount.amount <= merkle_allocation.amount - prev_claimed,
        "tranche exceeds remaining merkle_allocation"
    );
    if (cfg.require_burn_signal) {
        eosio::check(
            prev_claimed <= attested_burn &&
            tranche_amount.amount <= attested_burn - prev_claimed,
            "tranche exceeds finalized attested Ethereum SPX burn balance"
        );
    }

    const auto chain_bytes = cfg.chain_id.extract_as_byte_array();
    const std::string msg =
        "SP8DE SPAX Migration Tranche Claim\n"
        "Chain ID: " + bytes_to_lower_hex(chain_bytes.data(), 32) + "\n"
        "Contract: " + get_self().to_string() + "\n"
        "Snapshot Block: " + std::to_string(cfg.eth_snapshot_block) + "\n"
        "ETH Holder: 0x" + bytes_to_lower_hex(holder_bytes.data(), 20) + "\n"
        "SP8DE Account: " + account.to_string() + "\n"
        "Tranche Amount: " + tranche_amount.to_string() + "\n"
        "Claim Nonce: " + std::to_string(expected_nonce);

    verify_eth_sig_and_merkle_proof(
        msg,
        holder_bytes,
        static_cast<uint64_t>(merkle_allocation.amount),
        merkle_proof,
        cfg.merkle_root,
        eth_sig
    );

    if (expected_nonce == 0ULL) {
        eosio::check(cfg.claimed_count < cfg.total_leaf_count, "leaf count cap reached");
    }
    eosio::check(
        tranche_amount.amount <= MAX_SPX_ATOMIC_UNITS - cfg.claimed_supply.amount,
        "supply invariant violation"
    );
    const eosio::asset new_claimed_supply = cfg.claimed_supply + tranche_amount;
    eosio::check(
        new_claimed_supply <= cfg.merkle_total_supply &&
        new_claimed_supply.amount <= MAX_SPX_ATOMIC_UNITS,
        "supply invariant violation"
    );

    const int64_t new_holder_cum = prev_claimed + tranche_amount.amount;
    if (hb_it == hb_idx.end()) {
        hburns.emplace(get_self(), [&](auto& row) {
            row.id                       = hburns.available_primary_key();
            row.eth_holder               = eth_holder;
            row.attested_burned_units    = 0LL;
            row.cumulative_claimed_units = new_holder_cum;
            row.next_nonce               = 1ULL;
        });
    } else {
        hb_idx.modify(hb_it, eosio::same_payer, [&](auto& row) {
            row.cumulative_claimed_units = new_holder_cum;
            row.next_nonce               = expected_nonce + 1ULL;
        });
    }

    const uint64_t claim_id = claims.available_primary_key();
    cfg.claimed_supply = new_claimed_supply;
    if (expected_nonce == 0ULL) {
        cfg.claimed_count += 1ULL;
    }
    config_tbl.set(cfg, get_self());

    claims.emplace(get_self(), [&](auto& row) {
        row.id               = claim_id;
        row.eth_holder       = eth_holder;
        row.eos_account      = account;
        row.amount           = tranche_amount;
        row.claimed_at       = eosio::time_point_sec(eosio::current_time_point());
        row.trx_context_hash = compute_trx_context_hash(account, holder_bytes, claim_id);
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), account, tranche_amount, std::string("SPAX 1:1 burn-attested tranche claim"))
    ).send();

    evclaimed_action ev(get_self(), {get_self(), "active"_n});
    ev.send(account, eth_holder, tranche_amount, eosio::asset(new_holder_cum, SPAX_SYMBOL), claim_id);
}

void spade_migr_contract::convertspx(
    eosio::name  account,
    eosio::asset quantity
) {
    config_singleton config_tbl(get_self(), get_self().value);
    const auto cfg = config_tbl.get_or_default(migration_config{});
    eosio::check(
        has_auth(account) || has_auth(cfg.admin_account),
        "convertspx requires account or admin_account authority"
    );
    eosio::check(!cfg.paused, "migration contract is paused");
    eosio::check(
        quantity.is_valid() && quantity.symbol == SPX_SYMBOL && quantity.amount > 0LL,
        "convertspx requires positive 4,SPX quantity"
    );

    spxdeposits_table deps(get_self(), get_self().value);
    auto d_it = deps.find(account.value);
    eosio::check(
        d_it != deps.end() && d_it->pending_spx_units >= quantity.amount,
        "insufficient deposited 4,SPX balance for convertspx"
    );
    if (d_it->pending_spx_units == quantity.amount) {
        deps.erase(d_it);
    } else {
        deps.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.pending_spx_units -= quantity.amount;
        });
    }

    migrdepmeta_singleton md_tbl(get_self(), get_self().value);
    auto md = md_tbl.get_or_default(migr_deposit_meta_row{});
    md.total_pending_spx = (md.total_pending_spx > quantity.amount)
        ? (md.total_pending_spx - quantity.amount)
        : 0LL;
    md_tbl.set(md, get_self());

    execute_spx_to_spax_payout(get_self(), cfg, account, quantity.amount, md.total_pending_spx);
}

void spade_migr_contract::withdrawspx(eosio::name owner) {
    require_auth(owner);
    config_singleton config_tbl(get_self(), get_self().value);
    const auto cfg = config_tbl.get_or_default(migration_config{});

    spxdeposits_table deps(get_self(), get_self().value);
    auto d_it = deps.find(owner.value);
    eosio::check(
        d_it != deps.end() && d_it->pending_spx_units > 0LL,
        "no unconverted 4,SPX deposit available to withdraw"
    );
    const int64_t refund_units = d_it->pending_spx_units;
    deps.erase(d_it);

    migrdepmeta_singleton md_tbl(get_self(), get_self().value);
    auto md = md_tbl.get_or_default(migr_deposit_meta_row{});
    md.total_pending_spx = (md.total_pending_spx > refund_units)
        ? (md.total_pending_spx - refund_units)
        : 0LL;
    md_tbl.set(md, get_self());

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            eosio::asset(refund_units, SPX_SYMBOL),
            std::string("spade.migr unconverted 4,SPX deposit withdrawal")
        )
    ).send();
}

void spade_migr_contract::evclaimed(
    eosio::name        account,
    eosio::checksum160 eth_holder,
    eosio::asset       balance,
    eosio::asset       cumulative_claimed,
    uint64_t           claim_id
) {
    require_auth(get_self());
    eosio::require_recipient(account);
    (void)eth_holder;
    (void)balance;
    (void)cumulative_claimed;
    (void)claim_id;
}

void spade_migr_contract::evconvertspx(
    eosio::name  account,
    eosio::asset amount
) {
    require_auth(get_self());
    eosio::require_recipient(account);
    (void)amount;
}

} // namespace spade_migr
