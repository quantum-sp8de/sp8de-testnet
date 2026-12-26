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

    const auto chain_bytes = cfg.chain_id.extract_as_byte_array();
    const std::string msg =
        "SP8DE SPAX Migration Claim\n"
        "Chain ID: " + bytes_to_lower_hex(chain_bytes.data(), 32) + "\n"
        "Contract: " + get_self().to_string() + "\n"
        "Snapshot Block: " + std::to_string(cfg.eth_snapshot_block) + "\n"
        "ETH Holder: 0x" + bytes_to_lower_hex(holder_bytes.data(), 20) + "\n"
        "SP8DE Account: " + account.to_string() + "\n"
        "Amount: " + balance.to_string();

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
    const uint64_t amt_u64 = static_cast<uint64_t>(balance.amount);
    for (int i = 0; i < 8; ++i) {
        leaf_packed[44 + i] = static_cast<uint8_t>((amt_u64 >> ((7 - i) * 8)) & 0xFFULL);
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

    const auto expected_root = cfg.merkle_root.extract_as_byte_array();
    eosio::check(
        std::memcmp(node.data(), expected_root.data(), 32) == 0,
        "invalid merkle proof"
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
