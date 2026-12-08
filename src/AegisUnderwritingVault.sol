// Created & Architected by Shishir Vats | AEGIS-ZK (v5.3 Hardened Zero-Trust Edition)
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IERC20Vault {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface ISecurityCouncilVault {
    function globalPaused() external view returns (bool);
}

interface IAegisFactoryVault {
    function isAegisAccount(address account) external view returns (bool);
}

contract AegisUnderwritingVault {
    string public constant PROTOCOL_AUTHOR = "Shishir Vats";
    string public constant PROTOCOL_VERSION = "AEGIS-ZK-v5.3-SHISHIR-VATS";

    IERC20Vault public immutable usdc;
    ISecurityCouncilVault public immutable securityCouncil;
    address public immutable governanceTimelock;
    IAegisFactoryVault public accountFactory;

    uint256 public constant EPOCH_DURATION = 7 days;
    uint256 public constant GRACE_PERIOD = 24 hours;
    uint256 public constant DISPUTE_WINDOW = 72 hours;
    uint256 public constant MAX_EPOCH_CAP_BPS = 1000;
    uint256 public constant FIRST_LOSS_BPS = 2000;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant VIRTUAL_OFFSET = 1e3;

    uint256 public totalLpAssets;
    uint256 public totalShares;
    uint256 public protocolReserve;
    uint256 public encumberedLiquidity;

    uint256 public currentEpoch;
    uint256 public currentEpochStart;
    uint256 public oldestUnfinalizedEpoch = 1;
    uint256 private _reentrancyLock = 1;

    struct EpochInfo {
        uint256 startTime;
        uint256 endTime;
        uint256 availableTVLAtStart;
        uint256 maxCapAmount;
        uint256 totalValidClaimed;
        uint256 encumberedInEpoch;
        uint256 totalSlashedDisputed;
        bool finalized;
    }

    struct Claim {
        uint256 epochId;
        address operator;
        address claimant;
        uint256 requestedAmount;
        uint256 bondSlashed;
        uint256 vaultPortion;
        bool disputed;
        bool settled;
    }

    struct WithdrawalRequest {
        uint256 shares;
        uint256 unlockEpoch;
    }
    mapping(uint256 => EpochInfo) public epochs;
    mapping(address => uint256) public lpShares;
    mapping(address => WithdrawalRequest) public withdrawalQueue;
    mapping(address => uint256) public operatorBonds;
    mapping(address => uint256) public operatorCoverageLimit;
    mapping(uint256 => Claim) public claims;
    uint256 public nextClaimId = 1;

    event AccountFactoryUpdated(address indexed factory);
    event LpDeposited(address indexed lp, uint256 assets, uint256 shares);
    event LpWithdrawalQueued(address indexed lp, uint256 shares, uint256 unlockEpoch);
    event LpWithdrawn(address indexed lp, uint256 shares, uint256 assets);
    event OperatorBondPosted(address indexed operator, uint256 bondAmount, uint256 coverageLimit);
    event PremiumPaid(address indexed operator, uint256 amount);
    event ClaimFiled(uint256 indexed claimId, uint256 indexed epochId, address indexed operator, uint256 amount);
    event ClaimDisputedAndSlashed(uint256 indexed claimId, address indexed challenger);
    event EpochFinalized(uint256 indexed epochId, uint256 totalValidVaultClaims, uint256 capApplied);
    event ClaimSettled(uint256 indexed claimId, address indexed claimant, uint256 totalPaid);

    error AegisProtocolPaused();
    error AegisReentrancy();
    error AegisZeroAmount();
    error AegisZeroShares();
    error AegisInsufficientShares();
    error AegisWithdrawalAlreadyQueued();
    error AegisWithdrawalLocked(uint256 currentEpoch, uint256 unlockEpoch);
    error AegisInsufficientOperatorBond(uint256 required, uint256 provided);
    error AegisInvalidEpochId(uint256 epochId);
    error AegisInvalidClaimant(address claimant);
    error AegisGracePeriodClosed();
    error AegisDisputeWindowActive();
    error AegisDisputeWindowClosed();
    error AegisEpochNotReadyForFinalization();
    error AegisEpochNotFinalized();
    error AegisClaimAlreadySettled();
    error AegisClaimDisputed();
    error AegisUnauthorized();
    error AegisSolvencyViolation();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert AegisReentrancy();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    modifier onlyGovernance() {
        if (msg.sender != governanceTimelock) revert AegisUnauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (address(securityCouncil) != address(0) && securityCouncil.globalPaused()) revert AegisProtocolPaused();
        _;
    }

    constructor(address _usdc, address _governanceTimelock, address _securityCouncil) {
        usdc = IERC20Vault(_usdc);
        governanceTimelock = _governanceTimelock;
        securityCouncil = ISecurityCouncilVault(_securityCouncil);

        currentEpoch = 1;
        currentEpochStart = block.timestamp;
        epochs[1] = EpochInfo(block.timestamp, block.timestamp + EPOCH_DURATION, 0, 0, 0, 0, 0, false);
    }

    function setAccountFactory(address _factory) external onlyGovernance {
        accountFactory = IAegisFactoryVault(_factory);
        emit AccountFactoryUpdated(_factory);
    }
    function _pullUsdcExact(address from, uint256 amount) internal returns (uint256 received) {
        uint256 balBefore = usdc.balanceOf(address(this));
        require(usdc.transferFrom(from, address(this), amount), "Vault: transferFrom failed");
        uint256 balAfter = usdc.balanceOf(address(this));
        received = balAfter - balBefore;
        if (received == 0) revert AegisZeroAmount();
    }

    function depositLp(uint256 assets) external nonReentrant whenNotPaused returns (uint256 shares) {
        if (assets == 0) revert AegisZeroAmount();
        _rollEpochIfNeeded();
        uint256 received = _pullUsdcExact(msg.sender, assets);

        shares = (received * (totalShares + VIRTUAL_OFFSET)) / (totalLpAssets + VIRTUAL_OFFSET);
        if (shares == 0) revert AegisZeroShares();

        totalLpAssets += received;
        totalShares += shares;
        lpShares[msg.sender] += shares;

        EpochInfo storage ep = epochs[currentEpoch];
        if (!ep.finalized && ep.totalValidClaimed == 0) {
            uint256 avail = availableTVL();
            ep.availableTVLAtStart = avail;
            ep.maxCapAmount = (avail * MAX_EPOCH_CAP_BPS) / BPS_DENOMINATOR;
        }
        emit LpDeposited(msg.sender, received, shares);
    }

    function queueWithdrawal(uint256 shares) external nonReentrant {
        if (shares == 0) revert AegisZeroAmount();
        if (withdrawalQueue[msg.sender].shares != 0) revert AegisWithdrawalAlreadyQueued();
        if (lpShares[msg.sender] < shares) revert AegisInsufficientShares();
        _rollEpochIfNeeded();
        withdrawalQueue[msg.sender] = WithdrawalRequest(shares, currentEpoch + 1);
        emit LpWithdrawalQueued(msg.sender, shares, currentEpoch + 1);
    }

    function executeWithdrawal() external nonReentrant {
        _rollEpochIfNeeded();
        WithdrawalRequest memory req = withdrawalQueue[msg.sender];
        if (req.shares == 0) revert AegisZeroAmount();
        if (currentEpoch < req.unlockEpoch) revert AegisWithdrawalLocked(currentEpoch, req.unlockEpoch);

        for (uint256 e = oldestUnfinalizedEpoch; e < req.unlockEpoch; e++) {
            EpochInfo storage priorEp = epochs[e];
            if (!priorEp.finalized) {
                bool stillInClaimOrDispute = block.timestamp <= priorEp.endTime + GRACE_PERIOD + DISPUTE_WINDOW;
                if (stillInClaimOrDispute || priorEp.totalValidClaimed > 0) {
                    revert AegisEpochNotFinalized();
                }
            }
        }

        uint256 assets = (req.shares * (totalLpAssets + VIRTUAL_OFFSET)) / (totalShares + VIRTUAL_OFFSET);
        if (assets > totalLpAssets) assets = totalLpAssets;
        if (totalLpAssets - assets < encumberedLiquidity) revert AegisSolvencyViolation();

        delete withdrawalQueue[msg.sender];
        lpShares[msg.sender] -= req.shares;
        totalShares -= req.shares;
        totalLpAssets -= assets;

        EpochInfo storage curEp = epochs[currentEpoch];
        if (!curEp.finalized && curEp.totalValidClaimed == 0) {
            uint256 avail = availableTVL();
            curEp.availableTVLAtStart = avail;
            curEp.maxCapAmount = (avail * MAX_EPOCH_CAP_BPS) / BPS_DENOMINATOR;
        }

        require(usdc.transfer(msg.sender, assets), "Vault: transfer failed");
        emit LpWithdrawn(msg.sender, req.shares, assets);
    }

    function postOperatorBond(uint256 bondAmount, uint256 desiredCoverageLimit) external nonReentrant whenNotPaused {
        uint256 requiredBond = (desiredCoverageLimit * FIRST_LOSS_BPS) / BPS_DENOMINATOR;
        if (bondAmount < requiredBond) revert AegisInsufficientOperatorBond(requiredBond, bondAmount);
        uint256 received = _pullUsdcExact(msg.sender, bondAmount);
        if (received < requiredBond) revert AegisInsufficientOperatorBond(requiredBond, received);
        operatorBonds[msg.sender] += received;
        operatorCoverageLimit[msg.sender] += desiredCoverageLimit;
        emit OperatorBondPosted(msg.sender, received, operatorCoverageLimit[msg.sender]);
    }
    function payCoveragePremium(uint256 amount) external nonReentrant whenNotPaused {
        if (amount == 0) revert AegisZeroAmount();
        uint256 received = _pullUsdcExact(msg.sender, amount);
        uint256 reserveCut = (received * 2000) / BPS_DENOMINATOR;
        protocolReserve += reserveCut;
        totalLpAssets += (received - reserveCut);
        emit PremiumPaid(msg.sender, received);
    }

    function fileClaim(
        uint256 epochId,
        address operator,
        address claimant,
        uint256 lossAmount
    ) external onlyGovernance nonReentrant whenNotPaused returns (uint256 claimId) {
        if (lossAmount == 0) revert AegisZeroAmount();
        _rollEpochIfNeeded();
        if (epochId == 0 || epochId > currentEpoch) revert AegisInvalidEpochId(epochId);
        if (address(accountFactory) != address(0) && !accountFactory.isAegisAccount(claimant)) {
            revert AegisInvalidClaimant(claimant);
        }

        EpochInfo storage ep = epochs[epochId];
        if (ep.finalized || block.timestamp > ep.endTime + GRACE_PERIOD) revert AegisGracePeriodClosed();

        if (ep.totalValidClaimed == 0) {
            uint256 currentAvail = availableTVL();
            uint256 dynamicCap = (currentAvail * MAX_EPOCH_CAP_BPS) / BPS_DENOMINATOR;
            if (ep.maxCapAmount == 0 || dynamicCap < ep.maxCapAmount) {
                ep.maxCapAmount = dynamicCap;
            }
        }

        uint256 coveredLoss = lossAmount > operatorCoverageLimit[operator] ? operatorCoverageLimit[operator] : lossAmount;
        if (coveredLoss == 0) revert AegisZeroAmount();

        uint256 bondAvailable = operatorBonds[operator];
        uint256 bondSlashed = coveredLoss <= bondAvailable ? coveredLoss : bondAvailable;
        operatorBonds[operator] -= bondSlashed;
        uint256 maxRemainingCoverage = (operatorBonds[operator] * BPS_DENOMINATOR) / FIRST_LOSS_BPS;
        if (operatorCoverageLimit[operator] > maxRemainingCoverage) {
            operatorCoverageLimit[operator] = maxRemainingCoverage;
        }

        uint256 vaultPortion = coveredLoss - bondSlashed;
        if (vaultPortion > 0) {
            ep.totalValidClaimed += vaultPortion;
            uint256 targetEncumbered = ep.totalValidClaimed <= ep.maxCapAmount
                ? ep.totalValidClaimed
                : ep.maxCapAmount;
            if (targetEncumbered > ep.encumberedInEpoch) {
                uint256 deltaEncumbered = targetEncumbered - ep.encumberedInEpoch;
                if (encumberedLiquidity + deltaEncumbered > totalLpAssets + protocolReserve) {
                    revert AegisSolvencyViolation();
                }
                encumberedLiquidity += deltaEncumbered;
                ep.encumberedInEpoch = targetEncumbered;
            }
        }

        claimId = nextClaimId++;
        claims[claimId] = Claim(epochId, operator, claimant, coveredLoss, bondSlashed, vaultPortion, false, false);
        emit ClaimFiled(claimId, epochId, operator, coveredLoss);
    }

    function disputeSybilClaim(uint256 claimId) external onlyGovernance nonReentrant {
        Claim storage c = claims[claimId];
        if (c.epochId == 0) revert AegisInvalidEpochId(0);
        EpochInfo storage ep = epochs[c.epochId];
        if (block.timestamp <= ep.endTime + GRACE_PERIOD) revert AegisDisputeWindowActive();
        if (block.timestamp > ep.endTime + GRACE_PERIOD + DISPUTE_WINDOW) revert AegisDisputeWindowClosed();
        if (c.disputed || c.settled) revert AegisClaimDisputed();

        c.disputed = true;
        if (c.vaultPortion > 0) {
            ep.totalValidClaimed -= c.vaultPortion;
            ep.totalSlashedDisputed += c.vaultPortion;
            uint256 newTargetEncumbered = ep.totalValidClaimed <= ep.maxCapAmount
                ? ep.totalValidClaimed
                : ep.maxCapAmount;
            if (ep.encumberedInEpoch > newTargetEncumbered) {
                uint256 releaseEncumbered = ep.encumberedInEpoch - newTargetEncumbered;
                encumberedLiquidity -= releaseEncumbered;
                ep.encumberedInEpoch = newTargetEncumbered;
            }
        }
        operatorBonds[c.operator] += c.bondSlashed;
        c.bondSlashed = 0;
        emit ClaimDisputedAndSlashed(claimId, msg.sender);
    }

    function finalizeEpoch(uint256 epochId) external nonReentrant {
        if (epochId == 0 || epochId > currentEpoch) revert AegisInvalidEpochId(epochId);
        EpochInfo storage ep = epochs[epochId];
        if (block.timestamp <= ep.endTime + GRACE_PERIOD + DISPUTE_WINDOW) revert AegisEpochNotReadyForFinalization();
        require(!ep.finalized, "Vault: already finalized");
        ep.finalized = true;

        while (oldestUnfinalizedEpoch <= currentEpoch && epochs[oldestUnfinalizedEpoch].finalized) {
            oldestUnfinalizedEpoch += 1;
        }

        uint256 realizedVaultLoss = ep.totalValidClaimed <= ep.maxCapAmount ? ep.totalValidClaimed : ep.maxCapAmount;
        if (realizedVaultLoss > 0) {
            if (protocolReserve >= realizedVaultLoss) {
                protocolReserve -= realizedVaultLoss;
            } else {
                uint256 lpHit = realizedVaultLoss - protocolReserve;
                protocolReserve = 0;
                totalLpAssets -= lpHit;
            }
        }
        emit EpochFinalized(epochId, ep.totalValidClaimed, ep.maxCapAmount);
    }

    function settleClaim(uint256 claimId) external nonReentrant whenNotPaused {
        Claim storage c = claims[claimId];
        if (c.epochId == 0) revert AegisInvalidEpochId(0);
        if (c.settled) revert AegisClaimAlreadySettled();
        if (c.disputed) revert AegisClaimDisputed();
        EpochInfo storage ep = epochs[c.epochId];
        if (!ep.finalized) revert AegisEpochNotFinalized();

        c.settled = true;
        uint256 vaultPayout = 0;
        if (c.vaultPortion > 0) {
            vaultPayout = ep.totalValidClaimed <= ep.maxCapAmount
                ? c.vaultPortion
                : (c.vaultPortion * ep.maxCapAmount) / ep.totalValidClaimed;
            uint256 encumberedRelease = vaultPayout <= ep.encumberedInEpoch ? vaultPayout : ep.encumberedInEpoch;
            encumberedLiquidity -= encumberedRelease;
            ep.encumberedInEpoch -= encumberedRelease;
        }

        uint256 totalPayout = c.bondSlashed + vaultPayout;
        if (totalPayout > 0) require(usdc.transfer(c.claimant, totalPayout), "Vault: payout transfer failed");
        emit ClaimSettled(claimId, c.claimant, totalPayout);
    }

    function availableTVL() public view returns (uint256) {
        uint256 gross = totalLpAssets + protocolReserve;
        return gross > encumberedLiquidity ? gross - encumberedLiquidity : 0;
    }

    function _rollEpochIfNeeded() internal {
        while (block.timestamp >= epochs[currentEpoch].endTime) {
            uint256 nextEp = currentEpoch + 1;
            uint256 nextStart = epochs[currentEpoch].endTime;
            uint256 avail = availableTVL();
            epochs[nextEp] = EpochInfo(
                nextStart,
                nextStart + EPOCH_DURATION,
                avail,
                (avail * MAX_EPOCH_CAP_BPS) / BPS_DENOMINATOR,
                0,
                0,
                0,
                false
            );
            currentEpoch = nextEp;
            currentEpochStart = nextStart;
        }
    }
}
