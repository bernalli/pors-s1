// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, deployFixture} from "./PorsS1.t.sol";

interface VmStorageAccess {
    function record() external;
    function accesses(address target) external returns (bytes32[] memory reads, bytes32[] memory writes);
}

contract PorsS1CacheAndBoundsTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant V1_KAT = "../vectors/pors_s1_kats.json";
    string private constant V2_KAT = "../vectors/pors_s1_v2_kats.json";
    // A missing final address byte still decodes to this cache.
    address private constant CACHE = address(0xcace00);
    uint256 private constant SLOT_BYTES = 20 * 16;
    uint256 private constant GAS_CAP = 1_000_000;

    address private immutable signedRekeys;

    constructor() {
        bytes memory data = rekeyCases();
        // Keep the signed inputs in data code so the test runtime stays small.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory init = bytes.concat(hex"61", bytes2(uint16(data.length)), hex"80600a5f395ff3", data);
        address deployed;
        assembly {
            deployed := create(0, add(init, 32), mload(init))
        }
        require(deployed != address(0), "signed inputs unavailable");
        signedRekeys = deployed;
    }

    function test_activateRejectsShortAndIncorrectCodeSizes() external {
        string memory json = vm.readFile(V2_KAT);
        address account = install(json, 8);
        bytes memory code = bytes.concat(hex"0004", vm.parseJsonBytes(json, ".caches.t4"));
        rejectCache(account, hex"00", "one-byte STOP", 20_000);
        rejectCache(account, hex"01", "one-byte non-STOP", 20_000);
        rejectCache(account, hex"0004", "header without nodes", 20_000);
        rejectCache(account, prefix(code, code.length - 1), "one code byte short", 20_000);
        rejectCache(account, bytes.concat(code, hex"00"), "one extra code byte", 20_000);
    }

    function test_activateRejectsBadMagicAndDepth() external {
        string memory json = vm.readFile(V2_KAT);
        address account = install(json, 8);
        bytes memory nodes = vm.parseJsonBytes(json, ".caches.t4");
        rejectCache(account, bytes.concat(hex"0104", nodes), "magic 0x01", 20_000);
        rejectCache(account, bytes.concat(hex"ff04", nodes), "magic 0xff", 20_000);
        rejectCache(account, bytes.concat(hex"0005", nodes), "depth and size disagree", 20_000);
        rejectCache(account, bytes.concat(hex"0003", new bytes(80 * 8)), "depth 3", 20_000);
        rejectCache(account, bytes.concat(hex"0009", new bytes(80 * 512)), "depth 9", 20_000);
    }

    function test_activateRejectsMalformedEnvelopeAndTamperedLastSlot() external {
        string memory json = vm.readFile(V2_KAT);
        address account = install(json, 8);
        bytes memory nodes = vm.parseJsonBytes(json, ".caches.t4");
        bytes memory input = abi.encodePacked(uint8(5), CACHE);
        vm.etch(CACHE, bytes.concat(hex"0004", nodes));
        rejects(account, prefix(input, 20), "20-byte activation", 20_000);
        rejects(account, bytes.concat(input, hex"01"), "22-byte activation", 20_000);

        uint256 last = 3 * SLOT_BYTES + SLOT_BYTES - 1;
        nodes[last] ^= bytes1(uint8(1));
        rejectCache(account, bytes.concat(hex"0004", nodes), "last node byte in slot 3 changed", GAS_CAP);
        nodes[last] ^= bytes1(uint8(1));
        vm.etch(CACHE, bytes.concat(hex"0004", nodes));
        (bool ok,) = account.call{gas: GAS_CAP}(input);
        require(ok, "valid activation failed");
    }

    function test_fallbackRejectsTruncatedActions() external {
        address account = install(vm.readFile(V1_KAT), 1);
        bytes memory input = action(1, 50);
        rejects(account, input, "50-byte CALL", 20_000);
        input = action(1, 51);
        input[50] = 0x01;
        rejects(account, input, "51-byte CALL", 20_000);
        input = action(1, 52);
        input[51] = 0x01;
        rejects(account, input, "CALL missing one data byte", 20_000);
        input[50] = 0xff;
        input[51] = 0xff;
        rejects(account, input, "CALL missing 65535 data bytes", 20_000);
        rejects(account, action(2, 101), "101-byte REKEY", 20_000);
        rejects(account, action(3, 51), "51-byte CALLREKEY", 20_000);
        rejects(account, action(3, 151), "151-byte CALLREKEY", 20_000);
        rejects(account, action(4, 51), "51-byte CARRY", 20_000);
        rejects(account, action(4, 152), "152-byte CARRY", 20_000);
        input = action(4, 159);
        input[152] = 0x01; // A nonzero carried chain ID reaches the calldata length check.
        rejects(account, input, "159-byte CARRY", 20_000);
    }

    function test_verifySignatureRejectsTruncatedV1Header() external {
        checkSignatureCuts(vm.readFile(V1_KAT), 1, ".profiles[0].call.calldata");
    }

    function test_verifySignatureRejectsTruncatedV2Header() external {
        checkSignatureCuts(vm.readFile(V2_KAT), 8, ".call_t0.calldata");
    }

    function test_slotThreeFailureRollsBackConstructorAndRekey() external {
        string memory json = vm.readFile(V1_KAT);
        address account = install(json, 3);
        bytes memory inputData = signedRekeys.code;
        bytes memory creationCode = vm.getCode("PorsS1Account.sol:PorsS1Account");
        bytes32 salt = vm.parseJsonBytes32(json, ".birth_salt");
        uint256 offset;
        for (uint256 i; i < 4; ++i) {
            uint256 length = (uint256(uint8(inputData[offset])) << 8) | uint8(inputData[offset + 1]);
            offset += 2;
            bytes memory input = new bytes(length);
            assembly ("memory-safe") {
                mcopy(add(input, 32), add(add(inputData, 32), offset), length)
            }
            offset += length;
            assertRejectedCreation(creationCode, salt, input);
            VmStorageAccess(address(vm)).record();
            rejects(account, input, "signed slot 3 failure", GAS_CAP);
            (, bytes32[] memory writes) = VmStorageAccess(address(vm)).accesses(account);
            require(writes.length == 3, "unexpected rekey write count");
            for (uint256 slot; slot < 3; ++slot) {
                require(writes[slot] == bytes32(slot), "unexpected rekey write slot");
            }
        }
        require(offset == inputData.length, "signed input length mismatch");
        bytes memory valid = vm.parseJsonBytes(json, ".profiles[2].rekey.calldata");
        (bool ok,) = account.call{gas: GAS_CAP}(valid);
        require(ok, "valid rekey failed");
    }

    function assertRejectedCreation(bytes memory creationCode, bytes32 salt, bytes memory input) private {
        bytes20[4] memory roots;
        uint32[4] memory tags;
        for (uint256 slot; slot < 4; ++slot) {
            uint256 at = 6 + slot * 24;
            bytes20 root;
            uint32 tag;
            assembly ("memory-safe") {
                let packed := mload(add(add(input, 32), at))
                root := packed
                tag := and(shr(64, packed), 0xffffffff)
            }
            roots[slot] = root;
            tags[slot] = tag;
        }
        bytes memory init = bytes.concat(creationCode, abi.encode(salt, uint8(3), roots, tags));
        address predicted =
            address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), salt, keccak256(init))))));
        bytes32 beforeState = stateHash(predicted);
        VmStorageAccess(address(vm)).record();
        address deployed;
        assembly {
            deployed := create2(0, add(init, 32), mload(init), salt)
        }
        (, bytes32[] memory writes) = VmStorageAccess(address(vm)).accesses(predicted);
        require(deployed == address(0) && predicted.code.length == 0, "invalid constructor succeeded");
        require(stateHash(predicted) == beforeState, "failed constructor changed storage");
        require(writes.length == 3, "unexpected constructor write count");
        for (uint256 slot; slot < 3; ++slot) {
            require(writes[slot] == bytes32(slot), "unexpected constructor write slot");
        }
    }

    function checkSignatureCuts(string memory json, uint8 id, string memory callPath) private {
        address account = install(json, id);
        bytes memory full = vm.parseJsonBytes(json, callPath);
        uint256 sigStart = 52 + ((uint256(uint8(full[50])) << 8) | uint8(full[51]));
        rejects(account, prefix(full, sigStart + 22), "one signature header byte missing", 30_000);
        rejects(account, prefix(full, sigStart + 23), "signature header without nodes", 30_000);
        (bool ok,) = account.call{gas: GAS_CAP}(full);
        require(ok, "valid signed call failed");
    }

    function install(string memory json, uint8 id) private returns (address account) {
        string memory profile = id == 8 ? "" : id == 3 ? ".profiles[2]" : ".profiles[0]";
        bytes memory slotNames = "0123";
        bytes20[4] memory roots;
        uint32[4] memory tags;
        for (uint256 i; i < 4; ++i) {
            string memory key = string.concat(profile, ".keys[", string(abi.encodePacked(slotNames[i])), "]");
            roots[i] = bytes20(vm.parseJsonBytes(json, string.concat(key, id == 8 ? ".root" : ".stored_root")));
            // forge-lint: disable-next-line(unsafe-typecast)
            tags[i] = uint32(vm.parseJsonUint(json, string.concat(key, ".key_tag")));
        }
        bytes32 salt = vm.parseJsonBytes32(json, ".birth_salt");
        vm.prank(vm.parseJsonAddress(json, ".factory"));
        address deployed = deployFixture(vm, "PorsS1Account.sol:PorsS1Account", abi.encode(salt, id, roots, tags));
        account = vm.parseJsonAddress(json, ".account");
        vm.etch(account, deployed.code);
        for (uint256 i; i < 4; ++i) {
            vm.store(account, bytes32(i), vm.load(deployed, bytes32(i)));
        }
        uint256 nonce = vm.parseJsonUint(json, string.concat(profile, ".call.nonce"));
        uint256 epoch = vm.parseJsonUint(json, ".epoch");
        vm.store(account, bytes32(uint256(4)), bytes32((nonce << 32) | epoch));
        vm.chainId(vm.parseJsonUint(json, ".chain_id"));
        vm.warp(vm.parseJsonUint(json, ".timestamp"));
        vm.deal(account, vm.parseJsonUint(json, string.concat(profile, ".call.value")));
    }

    function rejectCache(address account, bytes memory code, string memory reason, uint256 maxGas) private {
        vm.etch(CACHE, code);
        rejects(account, abi.encodePacked(uint8(5), CACHE), reason, maxGas);
    }

    function rejects(address account, bytes memory input, string memory reason, uint256 maxGas) private {
        bytes32 stateBefore = stateHash(account);
        uint256 startGas = gasleft();
        (bool ok, bytes memory result) = account.call{gas: GAS_CAP}(input);
        require(!ok && result.length == 0 && startGas - gasleft() < maxGas, reason);
        require(stateHash(account) == stateBefore, "rejected input changed storage");
    }

    function stateHash(address account) private view returns (bytes32) {
        bytes32[5] memory words;
        for (uint256 i; i < words.length; ++i) {
            words[i] = vm.load(account, bytes32(i));
        }
        return keccak256(abi.encode(words));
    }

    function action(uint8 op, uint256 length) private pure returns (bytes memory data) {
        data = new bytes(length);
        data[0] = bytes1(op);
        data[1] = 0x03; // Use the two lowest slots so action parsing runs.
    }

    function prefix(bytes memory data, uint256 length) private pure returns (bytes memory cut) {
        cut = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(cut, 32), add(data, 32), length)
        }
    }

    // Length-prefixed REKEY envelopes signed by the profile's two known-answer keys.
    function rekeyCases() private pure returns (bytes memory) {
        return
            // duplicate root
            hex"13a4020900000003a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000ca1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000da2a2a2a2a2a2a2a2"
            hex"a2a2a2a2a2a2a2a2000000000000000ea0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000f4a27b52ac2301e6ccbb6550d9f505fbd0012bd6001dc926f"
            hex"aabdde29347d6d3e52e0c141a583359c138a26b20194c29a2c118737610639814bfd96d9df97a2d444167c86b2da521d8a35d9cf94be1f52950c9476c220037b"
            hex"ef7d3bf7bd025ce590ce47472ea577e4b63fe86be0f512c78f4aa2ef68dba37ef9edf9f7e1a29bd3216abcd1b9e508fc78669eba6c7557141d32ad69b7dbf2cc"
            hex"6fc14a45e5cdeb07081fd7008cb1db3158039799663d3c415862992c25833540d054149a95a8d94e893a699a2bbba8c2006792e038e8b58f15021ca3d8d4493b"
            hex"1607bea1b7d9b7c1c97b9a6b5a79991310e266878e83e5aeb6c8b3223d0312ef2a60d8c0385107d856df7af25a9a894d0dbbe7c882b1f76d4987f563268bd101"
            hex"a10d8f6c68cb117d783f0a01a6b5a917ef12fab2befdcc1d805a5af194355e218fd435302d30576dc074f3fb827475f22c7ff9cfac0756f240abdf009f97580b"
            hex"dedb572db64c82dda30ca54a756ef7cf8357b560735c26f03022cb307c4f4813326ca653a50293240d6c5937275f80e9bbfebca87a78fe73d5e4117ee746f5dd"
            hex"aace892db99514d6f97facbfcfd49758cd68bbb0717ff5167f7a83be5396933d3affbb84503f1d10e43ee587e9af036713915499b2b3214cd39477383c4e6f8f"
            hex"c3b9bd77152a90aa740c7f9c61d3c44c4aa06d547d452bb8c13d9ccc90bfa38e421f0519bd74c3e61da6a8aaacdf637fe7f66bd0cca355cb18b8bdf737a31b26"
            hex"79a8bdbbea5dc3e6c510398390a4700c77f2bc9522166c46608124130a45846c49fb0b7feeebb033e6798c86e62a7a3ac63dda7ebe1db56bb91ccedc1d975637"
            hex"989d8c977c309e8d65d2bd0b629d81f309683e9e2d8113d6a6b6a1f1f4ab9d8c93fabef311ca5f5ecd48891070eedb74f6bfedc58f96e113d07403a9ee52e961"
            hex"1a726088ed574f51e2ee8f65a844be649ec995871c27a7739acaa2601b8bc8ce2c2114591cf44137a5b88ae4334d79906b93f33e2c7848a68d85eb5744353bfb"
            hex"e23553268314d61b8af01bd2b63bb2f2a166126fa28e5badf5f4b0d2c10f7e54f1b2b341fca69ee981b563a7141e4bf7a0bc34e698530f0fae4d33097b74d88c"
            hex"ba86758f5c07fd36bc543119fa8b54d971fee143ed9a0c442ac230b2152c705ce27dfb145ca37d1249e2e205f5887cd32338a822a4582a174f1043f38e552b4c"
            hex"fab6fd528a5dcb03f01b8c05776905798f4e4540a7a79c021515f4aaa1ac1e4e711be9dff36ffcd31e64f373955e503ea7c98617b7b3b4d7fc121b57889b90bd"
            hex"22959217d33648fc231336ad998639f9d07be7aae629287a616fd3c8a95b20eb25a6c086a83b9b3be42f379f604d046887610a8ffca006c187d3241229d49e6d"
            hex"c32f4dc419de8ffddd57250b5e81a1d4ee205febfbfa06387e9a7af1b9080a527a5b8affa66400db74310f97a04d9944d95e8fdcefb1f3f2d08083a1fec23639"
            hex"65d001b9df180abb023fd469dcf939752d90d45020a7f6f55843bcde5232f66cb0289862f09618430f9791f13584fe05aa1947a9f4dcde09a2dfae193d4a14ff"
            hex"502603f21546b61b132fb90dd7ff1ee1c2d429cb437f5673a7f43167fac7c15d22fe061140c158e1241022ce0c0d6d7e286904ebb6dfa741f9082331f09bc777"
            hex"ec8b6f79d3697222e7c46d5b5bef5c563b9242538b8375c4aeb5a866eb1fde4c3dd112f613a5d41016c5b4180adcbc37033003fbd5512e712e459090c0ff1380"
            hex"ce51fd22dd604c276ae45c118f5f2bbe175091661225022e5c421d79f7e70a2c390b4f3067cf287517bc1e2d744577f7d5015d82f49e4290330ad6b2af5fa685"
            hex"ba06dc016281de31eaf0f8f773e9ba6046d47f5bc7f9e56db31d9711f01db149f33d75e458d2924a9df59c0afabebe33c9f5a55169e30a0eaaabd35895895a88"
            hex"47ccbe6d2aa15edbb0b4f6d1343d295c8b54517c3f80fc632959f573d75229aa2d7fcdfc0f15f51a2dc340ad6f90f28a28b52dd78a6d9da2fce07bde8c91798f"
            hex"13fb091403424b6b22f151a5368033a5c2c33513919c2c8fdf33ec7a3c18fd878136779b6b56305ebd29d472724dee2771cfbf8f6c3e41ffdf16dac58b83c1e5"
            hex"f504e72c98e19f171c26fd37f50cf48ccf3bdc539de62673439c83ada261b0ef760b44f0c03df051597b9103635eb12027be7f6ed165ae90fae2b3cdb42d3696"
            hex"a7ebbb5d9c033d97668b114287a290b0e6724898f73e0e3d6ebaf8c421a6d4a2412311fbbbefd4455ccc735c49c46349c929699d44faf36b2a674bfda34a1de6"
            hex"619fe4b3fe22ce6e9b7d0d806424bc3b1ad5f291cc3b47d69121da24fc319f4a7130f9af7f3e631dad40356138bdc5cf0026f385008f2dd6c9d38dc207b5e780"
            hex"e1f54c2fe7ffee12d4111197866522a55525d8d75ff8fd9abd1b097734dafd63484d186a65cd4b422be5585a72d880661978789d8260749b69ad1550ecf0426b"
            hex"165c5de55100750aed3753b6edebc6e9a3d56b12890fabe1738e62a646624b6d77ab9d7794af6a4c02842dafdeebe79c01c0d6146ea31aedc50dc0a15288d8ff"
            hex"74276eeee2ab6207904828cec1260cee24e9a2b42a09ff8f7319993358ffb9eb0a7038b82cbb2ca2b5205efdaa2776443dd5a19aae6f53ceaf37527469d5e4a5"
            hex"f90e7804121011190d8ea0d8e8dd2ee56fb7e861d8c4f10ffe12ae9b5dedf932ddcf067ef065ca43d05a3fe7fa06d21cba7e8648bdac35e496a2257db034afea"
            hex"6ed44ddcd607cea3b828401de7a03c3042cf3dde268b6a119faa800ca3b9dd570e9089a53fdbe093165b0cff0af3fa2f35779ace41cfd3c95314feef6ec20e0f"
            hex"ffced24bdaf1d2ae7ac85fcbae006b1d4564b7c3268e235f1723e0eb8989ccad9498bfc419a596f64a7090208740069484b3ba02bf107c5187ce4ed316d7dc63"
            hex"62d1beb666611a50f19aab4b929c73af81dbb2b71ee8981d301d7d36e2aa6d76572d1108ab55c97141396f7339b586dea9212b985193598555ee382295445ef6"
            hex"ac5134c34c6618f4cd5898eaf272ff634eb6a533f9da8a8b82e3c0e5bb09edacc3a100d13e69132dc3646f24c6105c70f0a66cbfc27627da8fb8734452dfa0f3"
            hex"ea3688fccc3466e17b22087b36197eec3b1f7b578880bb06c4e2d3e2e4b2fa21c431d0d896c13bba751c16baf55349cecc9c937bdb984bf70169a90566f16424"
            hex"240d0bebfeb9091a9e3edbc142a1045cab341b4055ffa2b998c1d57be9f54ce9abcb3fbaaf90ffb296dd45a92d1f1e69237b90420e215b3220e111564f80c20d"
            hex"9b8415a399df4502da036e272a3ad305c9d4675b2868c189e77ea0451a00b3cf3bcf177121711432522a29f02c6617bf2fca175e01640cc6daf25f3e137036ed"
            hex"c1259ff8c83b563a0c8615e8dfe1c8750da6476836c78c4f603779283b97acc0236dd3ee6f0e850cfdf76a50a5dd83bc37064ac36cfb1cfa5abdaa8fc6ee5549"
            hex"1550b057517997d48f1d4ab6ade2d70028bd5c015ee8a178805a11467040f66498ee3437f8e1062ba0e0b7752b3bc389965047e006d76e97daa4a852bcd564ae"
            hex"48a2bf52ba74ef07bfea2189b28e1061bf98254db897f3de09da6d55758a17af1be0b73ffce58faab27fe921b9dea48404db2cedb3d165f542ed879037b09258"
            hex"b12bee23d343c0f0409a3a150030a9f77b19a8a9628100306dc3c0ffd4cab4d4679bf2b3cb37a50466cc0c16d4d1ae5e45c7e8b91d9ec135030cffec38d8322a"
            hex"bd5e5434fb6edbce7672091f4ae514c4d553056c834805ee39318777b01be35ca6cc75fcebc45853b6405cdd4cf8cc375e0ecc012019f9b412e69a00145a7edb"
            hex"19bae1a88e04b5d4e54aff1dccbe050d436776cc3e1fb3bc7207a6a9291eaafdd08894cfd6cc1d7f456b9754747f2d6013945bccd595b275a6f3396866c07b30"
            hex"fbc43cd4031320ed833c71c244cd0c9d7b56f6a411c7c393a1ba353fd9c26d66ed90c32354547b14ae968b7fb84ed0216f1e0bd68f6d1d8c1d7920c14f7e7195"
            hex"8206e2107e2b2c36c999859d60e4bd0be94d6b4c83e371c3f2aee03efa86c8162e4f5f48c30b7ff7d4b2b196273d90d9871a0baaee47a79a551d2ea11e416987"
            hex"c674ec6ababa0d98d744ef4c45dc3719f66782f76d0a9e1e296d265478f352a6c8d1a44437a02cb7768379d3f643220a0068e100a8ce1f514f62d61cf634cb35"
            hex"a4cedb9ae7059330990cb728b5c6eff8da19619bb4f1822dc23b1a46512737b9e31a3dba707c216d6cb80f70beeb91686b90ce4044ff4b6a6cad81cb7c3dd434"
            hex"ff34a9fb8171728d6b1198f797b77c7d705c60423febc0a0c3df7728a3ae683b2116574a6ed666b850f59956f57166c2647d42758a3b45189dc13b08bd9a471a"
            hex"0f92a42e64bc0a67d5164b7acab9fa807994e3910dde51e2c3a08f5c93af6fe3b4d64902da45af72deebec3f053b4b50ef83e1aef20023b2b87998f628bb7262"
            hex"0a26100e1c3e60decab63f1ba1d3135d87d2d1f4b117cdbd798316c66384d137daf00a7ea63d7582aace3051735afe614c5efaec0a69c94d50ec0c1cc97cc460"
            hex"d2bcfc5f613c7b58146d67747a1f95c82bc86bb0ba88d88b515a3095992f1d90b6b9603e2478000c9daae7449b74b24fa432d3c931d69763acfac6e0b25520c1"
            hex"f817f1519b976bfe6602ae8c34512d51a1a56fc5a72885cc98c632810e1c37166a025ccdf245388ba7b6a9723a3022ed6d30f2fc293c5319bd35da8ef9c3b85c"
            hex"35617ebbe7ead0214fdf3ebad78d08c9d507be118cf8dfbbf9d6910881a9ac972414432434225ded082d81e5a746d4fdef8aaeb662daf00482f6daced3b9dc4d"
            hex"77b07de8eaab5acf3e0ddf4c74dd49223bbfdda9a2e95027d417bc6087db43063f8c05ad82c997fdd1738f92ca7d0ea0cf3386a3f080f7f642f99935c6bb84fe"
            hex"3ae219ffbbb1a36944c0dc7b5e2cd4862f071597c2497970f06f222480a0a95445874bbcb0641b5b695ce62e22a05e4e9641d02daaea6b0e16a650f847379e7f"
            hex"0e9acbada146736a567d894f93b757a02b4126f8ff075eeb18f5c6a164d61150bf8818ccd8078b59477f37d31e5999de0793d5a0d135907f0255ae6ce43b68da"
            hex"34592989c6be9ded67f952eef4fed4a211f8f1a1f16db93e0836ff6df724bf503603e3883d712840dd779b4ee7bb1256d160c1a1ef89819f65cd4f71133cbf3c"
            hex"5434d205caa560e14f0cf177afc2b729587e67541db98d1aa69a7053604e1e6d2f055a2b097e5ea2504aa212297b3e8c9c7a30b6fb0c2563a5e83035e78b2f06"
            hex"5804518fc6c17cdb7b7245c1314f7f78d81bd6d7b56fac6a1bedbd1630818eb24b97c85ea09f8717a9181504c2c91da9687cc301e819b465a0eabdef7be7e550"
            hex"e4db827fbe09b33f69dd835223804d8ef27b8f818ccb7badfa0f7b1759e92a16676d66649d877f72fa20e61a29e48017570778a1aa5acb92f7391c706331a798"
            hex"dc575816e2e07467a60237c7926cf1db8cbecee2488673d7c622cffb0a43782a56b0f2933dfd54dc00483a6bc3e26bb9828fd17e54e92fb2994a3586bd7aa45c"
            hex"f2efba2a4a57a601363fd998036ee5edc899e567d5dcc52b9194548d6bc9a481d1d464df066434029eb0a759e185f2fae55375577d90d5fcfa7757e945e71590"
            hex"0731cd00aaee04ef6f2b10958cbb0bd7bc0a5fe3e43d8b8399bb5bd8dc2127d37166db601a189e83e9e4f29be44ae2d7ea0bfcc34fa1596270215da41316f203"
            hex"651932d6141b403201988d5828873d529a1eca5fd41f73c40bdc70c99d9e90879f81d9ace91a2c1de24d40290547b62c6aa58e0655217e9f4d43cb8270ef0474"
            hex"b3d1e815fa46a13da7bbf93781190e1c788b298090aad5d747c3f2fdd5a2b7ef2d5e635c3dd62546f815d5b831c06359b8c815c5a815f7f938ffe869068ef555"
            hex"43bdd03788b9ca2aa434f24f946d61bab8d7369cbc3f069a7e2628580b4266e1a5ac3eb1e66f6d4642a25ef58f8a6e10ee4a465574b027f6d207079900cb0763"
            hex"2a1ecf7afdcde46010a6899c761381900f2a3c5b9629c8ec4c912f5555a5003e5198fa0b0aafb647c85c51ce332e5d07cff5ab57b9839e62d1fbd36504be1c4c"
            hex"713e74da41067b9d40bab24d8c4f7ec573ef9ae27d08fad3a414c57e62af9e373fb3d5516228439a1cd19a1e69bc9f98b4de98e322cdcdaf166e5f9fda59eb71"
            hex"40d619302c4e6acd36c6baa590a474b8482d94a056784a8fd1b8fbc1310a3aa2b8d718eadcbcf31c5dedc826da3b4b911bf49275dcc0975593c5acc1b9624bca"
            hex"c9ea1a0c3a5caab9cb7a51950453eec718b02875e790316481b2d6895aa8dc57794636a5c20d31abfe0e410b20738f73643db3c928cccb5d0f76b70961d0e433"
            hex"00d037b6ace2045d90ec45ef4cd6ad538c62a1f3e168ad9172222101fba91f043a6e3bcba0e3ddb66e8494d36def97b5df72f61f38d7f4a25abc06ab4626ddb0"
            hex"5b90422f496593b80a35e69b1ee8b2cb2626c7ccefe920264913a11113acdf001138803544500ab0f06d655fec02c7666af85f9341fcfe8cdd0a90ece6af941d"
            hex"35a9862f885b5d9814e606d523bdeeacce2aa0d523b82c1465310a42c9f960f81bb633a4dcd20c5a673d16934e781aa97df33cfb68dc7d8be48c71688aa31e04"
            hex"349109a931925ced94c67d5794f5791429ebda62854f754baf6c17c686003e3df65c2b67479943c3b437fad930e1b21fb82f7f35842e1ac682f1d3d96ea4edb9"
            hex"19b5b08074aaef40ec2e17f82ff0d9fd23fd41a2c95aae19a787b65d05c49f02dcaef69430d3d1a056b16a12c9604a4a5d3aa9b6ffc4d3a43e80cd9ffdebdfb6"
            hex"a05f5c99cf96b221c2a51c4670802e19979888ed3f0c681b7ea03e01f78d8f412217614bf53930c7768642bc56184b84984bed90bd2792d811d2ac0575f594d9"
            hex"d0cce0b74ab4f0a2c42d167f441d078f35ddc68cd14e9d994d558004a39cea98380bd3e6ed7c"
            // bad slot parity
            hex"1374020900000003a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000ca1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000da2a2a2a2a2a2a2a2"
            hex"a2a2a2a2a2a2a2a2000000000000000ea3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a300000000000000114a6d0ea9fc37a40eb8de09f0823176e3000d74fc0270eec4"
            hex"42c5f1f45721d2e3e608c56cbdd24d4493bd1dd7ec753b09c0e6df978646e6623a784c800e6ca65fe2b73f91d1a73115a0f234d05d757a42e28e52a00b97cd43"
            hex"04d0cf782ff65a600b4a40b6c03a2292b5102881ec2381901db033a3b8b974755edfc9f6e88c5bdb8869e40442a623161be4df658002ba242f61133b033f0412"
            hex"85f1142df5a19eefebd4012e4173dcccc589b4e3cd480763fe95f36d8881d260f3dcbd5b63ca9e035bfcb5843af8f7590f02c59c56aff6cb0ca93317a75cad99"
            hex"3dcc2c93ce1f224db6f827c7bc802eb58304f424aaf69874ffb8cf79814a347a044a66490b9c3401a3117ac6c29bf174810ac9aebf8366fe4c264f21382e93af"
            hex"1d11d59f229ae0484605618c6c8ea452f03d8a1bbeee3575957db72af681d53ccc168188c74379069143c89c711dc5b531932fb96d116036ab42fede3b29a21a"
            hex"ead1d10ff9b9f7f93c24278e0451feb4a6a3d720be94f552962f23e9fcf17e9a1101a9878256560e4eb00dacfc1790c9ce4968c48a7ae4c119826b45782a9dfc"
            hex"fbfc44be19b8de44fc340f77167e5f36e4eb26eaddc8a0e59e53381acd145f59ba8dff856c2f9ea248102c9a872b3192540178efc6b517d365e9c08b8d15337d"
            hex"fd1c370a7c2d8857e4ec8fd8ea1df73ccffbc4790d005b358b8e51f67770d1d7fb0d4163254734cab44d7168e309788a3a6cb81140e8a2f7284d2a8e6a343cfd"
            hex"f3611290b571f242b4f03a734ea57331f07361735059d0ef0ceab07131511029177b61340d1636a906438da3c71a4bf9e2dd1a265491f876487295ded9c59d69"
            hex"46cdecdede712ce657d28a5da7452f19fecdfe50c54e057e40a3d1de912005444d0c2592eb022e638d24f850be160d7dfb858a3f7787cdc78df4ad9ced1d66a1"
            hex"4b9228027f7a5fd25a9457bd9ca42dcc2a37b65e3dee47e76a29dc57ab93b8da4e1e5a6ae2c964e1d4abc051e852bd751f8b124fd88c4b079ae2bffd0d26b838"
            hex"9b462d84cebd03abc35c0cf58511e613cce5f57c8b7e33a498255e59da4279385f0bd3a79c544e934756564fefc18a546756111cd5e0b659e0d9e9f855b21dac"
            hex"603fb403a6da20b97392c090796294d253f20bc0e21b2436bd5b6d6b9179f382524b1ba786dfde885d5b79f3b1c42164463d32c8710d4413463eb55d9f4d4928"
            hex"06c5428a02b9999b4c8cbe808500d9eecaaf8108134df3bc795c631a83312be5698673c605a958c3897e2382728f707e4b8b2095a0ad5ad3771025c807c55492"
            hex"c8327450ca514cb6634e2aefb68701ca0446c85f37ba67ed2ed587c0789f5f1c159ab99602aefe43c575ce37b76051d2f09934f6003d2a0fae368c39db4f1672"
            hex"552ab6a273f3cb9d9d1a3c27b0c1cc98fc87f3ae3b7a6f63f30166c85477a9ecb4a950445463cdf6e77c9d864c9f80e75ffe4c61aa5fdc1f5d1deb2fb8bdc2d2"
            hex"86656b67f22d39781ed4cc69765bb0ea5006f5e6aa31bf9d6a024b0e0105b93a59f983f6dde59f22a373fb678eccd91aef228ec8168ac5d89438ba074704a9f6"
            hex"f8c05496ba651ff520c8dd999220e1ccdb5ea0a867be1712e85966a9c9d3a2ddc86bc1b75fed599f9b29a3be1570e8836ededde5cc8706a759bdb5c067682799"
            hex"a79801c46c599521396c17535f8c2ee2442d725ae473d2e73d374eb6a823709b7bde4f10153aebf4bd848e393a03639ffaa5c16d7db237c75acd83164819f9dc"
            hex"6eaddd4e49f9785f21ae511d541f89d79407d7a1e0b18c40a4a2f580b82307ff6d2dd8d79bf8e913980c74c28750a36f40011710b2faced43e6e01e6403a4f89"
            hex"8f8b9738b587e3000159962cdfa681916f2b236fa53c134d8ccb6f9b2a45f6aedbce5daea712e69d92826ea6fe553ed5b2deff3ca66ab12656ff9d6cc636e708"
            hex"1e8c3bb30108bf3ad208aa20c966aeef18bc0fa069c36d87b3243a9c68a8af8d8e42275232758af8af29d6627761df2e0615a162dadb70e16ce678e924ac0566"
            hex"325eda20e87f7ac978e4907cd78c83b0aed0b0e3064a4565e963da4bdd05d43a9b0849e1f20b1e886078e4202c7b919952b231c924a0063ae6d65153487c2f77"
            hex"67839978abd153f10b53e4ab5959178ceea71f69fd990b6a61163461de5aa41de183a7735b893dee4fe0e37131727ae4b07377cf59e2e81d73320879c69db9fa"
            hex"04066a92c82c7f80d7859e65e985f7d61e551c9f8b8ee6f7d3986c81829305624158b4a530df165e0b5323bdeb1f19a9afbc7fe096aa83c1101bfaefc8cdc87d"
            hex"073a487c9878cde58fbd9b67f09743f46d440d9aef1244d9eb76e5fab56bb0b15f1646389d167c8ae6c49ef4fea28a38a3043f4a1c07c51771acabad8a644d3e"
            hex"e7eabee5bf711cc3c79eb9845fcd110edfeae267860bc38d87307abe226ec16d3b6267cc0b3c30ad0784bf42124125bc4cfa75c408d030fb1d5f1502a2ad8148"
            hex"78f1845c69b17ef2967e87d86fa15fa940021155e6eb57e9146aa22df6ea7da0f89e33d49bd0b2348431b6c66344d05cf8be863505bf83d62085cd64fa11a0f5"
            hex"c31db5942d8494a3f85ae147071ecb8a546bebf79119de6488318b27d72044227965ab0e99c8a9c6d4b14674334ffd57abede8c2db4c65b50d43da808120627c"
            hex"50f9158df4760bfb6f2ee58c81efe3f04159a0d54acd629665729f72dde28fab2d90b2d19454086a71c875f2c3a755d05712d9151dc5354aa30b6abb5eb90b3f"
            hex"cc772c1e51f492a14894cf118dd5f0da7a29f7594100c38c2e6adf4650d1f6b0fa0622d7677a8ec98453928673cf30eb3edd3455705aedd1eb8a1d3a5730b021"
            hex"4383a58245fcc058ad8a5388e24bc29da976248ef592ca59a017ddfe69d2b8b3b17b786525e33cc746c6735531d197a848e11f1d2efe7b818dd6f21b201082f0"
            hex"a9754b97db24907695d24cba8c77e2f9852d91c02646df14c41f80fd37c3252646cab6d25d24bfd647b652c9bdfbb7bd7bb95b304a068892ec79f1ade087d5d7"
            hex"2d439fa75b6404845c0efd5894321cb76abb87d46d4a32aabaa8f2b44d3af5576a80594ec9c0ce3cfc1571f19d6c2851d540da1f9ca4b5e9ace685ed5e8c7494"
            hex"de6c54170adad6dbe5b108fdebc0b528bf2faf78463b8b2abb543d0e202f51945dfbc363d46f9f1c55f54f9eb3e02c97e8a53721413110c3299ec8113924b152"
            hex"8c026bac45303d5dd39102746c8391a493e7d3e1176a69badc086658075695887edc67e67882e363667e22853e4f12f2c4a2814e8a1fa10837d85c1e8dcaf166"
            hex"e529e9fb6fded5307d40cbc2b575362f60f3db5ce640d7465447d4473bd202b9af379db3f0689d745d08066471d094930fde87bd35b3203f29225f8482e18f43"
            hex"0182fdb07a34f113656324a5a09efb23c5d4c33a0cefee6f774a579f175b6dd58806db2bfb5d12c43469900b3e292d51237ddefb239943fa84326d535a995400"
            hex"13845c01255c497d1b107f8a3f05e46912fd7d558b0f834ea43214ccbb29fb3e015e4855935db47f89d0d374fbb79ae1433d2ca4890b9341def659f04c420bae"
            hex"2c9030d575d740e2f02fdb4f6f56381250f1862bbbba167a0ce546af4d66f44f9dc3bc0207e121de44ce7693fe065c407d367fc92606048d58680123b4a7f9c5"
            hex"cdb223bee2315a0be7583ce0a6dfde33ec427f68c1bfdb783638c5ea8a340cf5bfd7a4cd81f6e199e4567027dad7f355b9f35d06ff0d8a2b88e5160dfbc208b4"
            hex"cbf2e743ba9fe3c70f42135a6f7a468593297408032bf9d4537d01f7db2478cffd9334732a53fda2fde062718ef8962e3639d1da855ca07160fd1694affcc05a"
            hex"8e42630d9baeba309f851a5c0a0113326bcf3d366f6f088bcb3e75a55a699de36174d872ab3c51dd382a1e95d0d10f27b5d2291dbf58e525041f281321df39ee"
            hex"34e6e7faaf80d61d65e2c066da9f8bfde027a7451e9dcab15f535e9216d52b482c52d6d2c4147cba1baaa96515167652b3c7e3bd178bdacd773b490db60ccce3"
            hex"730894346bfb0a745e676b9db4f01e78ca044b48bd200d9e269194173a3101d65444af31d7962b7ef74f4d7855e2a7044a484e81f05d8befdfde1a373471618f"
            hex"594776bb4fe9a5fcda268b3053aed9ef326b527723e1b9b832a712bbf0bc098d412e210624b97d549a2a613e682fbd19370128aac496d37e6ee8d8d12efbc731"
            hex"b0c552af162efdc612a61c241c005ae98143735715928f659581ab9bbfb4b9fcc3ab8731327dcc3b7d7767bba6ae8d6acbc536f51c4d9d7f5a585ede82a06e8d"
            hex"33cc95ed78dc55f9b7cb093309b3b387e1995083fc35e98070ebfca3fd0d43a302ddb77265cbaf020692b590d8e83a415b5c6c69e2b494dc2174ceee23b0ead5"
            hex"0e28f037e824c0891e8b823eed9daf912c2e4776e0c4744e42a655735d71909eb1100258aaf5d2a91ef69065034a4888d807c5ee9724fe2ca0d926612dbc9ba9"
            hex"e3d9f8d21378d4d4b2496d6cd5f55f34883a5bb0d8966192b805f69aa1cb1d0ef7c00849c874abce61e07179ea9be3b1bd291946403838558d1e5d46f2e0dd82"
            hex"e70dc8afddfdd02535ba2a9ea988daf95bfba8f299b21c99b671d4e483889775c9c7ccfbc80834c3b786f287f2d0474e8360b22f7f595c2ae3f0c26761446e9b"
            hex"4e2ab4e5d5b3affa6b138b9e0d6efddef90b043f78771dc60f10dbaa7ad5eeccc811ae42a13194df45705b7e0e90563cdbc68efbb655a445ad0cad686254edde"
            hex"813a51d64a9f4b60ee8ab8d378ee4b336b1fddc2a00f83105bed3daca64ee715f49b2448907f8d78e1b7f86789f216ce81f5fbd252784044d5dabe5979896734"
            hex"7dba944114bd645fedfd330b661b4bf5bd102b4ecd940ec01c881da6f146a30a734f82d1800c113824556d09f2d9d6d54fe68390a0bebed246e5140cbbc5cfc6"
            hex"cba1fa879c65828c9394d26fb9b01bc7141cbd1564ab17c0de5ee7a46c3aa2407a24a603386165b7695ed71ec57e5d22a97b2459b87501ec7f67e0a25cfa5b78"
            hex"5ef7ffe18b1b8c9a57e979dcd36dac31bb9f75745bf10c5601382ee321016d9aa772675ab15445752b260838e271f404185f9c8f5441b1d19f83e11cc939069a"
            hex"de424dd560cf1e032ae07dfbdffcda3dd4f8491a1494f67f67053a4a79e1ab0e81d6e0bca583fd98d5e08e694aeef4e8d2b3b4f9bc31663261e4a3d9655e9e20"
            hex"de2c48654cb5cd1b7b877af339db5e0296ec9f993b741910030a236cb15d4382ad233192e91bc1ecc43561cb063f6ad9404a3e56f89c788702ede2972740706c"
            hex"d5ce87c0effa7b98ffbf9642b73131d7e78e7560157a095cb16168a794966530e8d564261fec17a8bd923410d04fada409ab0d5037e9be37cbd9949b8923ecd8"
            hex"c8f78b7af3e07289e34c92efff76ee63b09c400cc571324fd3c72a4734cc035338dadf2a6524871c321943d2cfab1e73fb6d3a890078bcc60b589e148a318b33"
            hex"57e2a2833931a37801dd72b839f989ffc5372d53f64a637128ea5e48d87d0f9dd1602242ac82fb9829c6ad83163d52b481be42777ec61e20672ea601f215e019"
            hex"3c8a95c4a27c576d8d4176c8c77cbbb268f02f805b4a0ea56537775a2143681bb66279902e9314367d577b15e06c344f546d9f78e91881e04d490909e5230a4f"
            hex"95aff3734a953c793ddd0a42bbc904a9a17ec966b81a7eb35ce5a2506de551671e71625abf9f309bb800d4cad2ec32f0d6362aab5a898947a98456990aff1cec"
            hex"fb243a5869315b75a9250876e98402a0d4722a66bb537f26db5fec24b3433caccb59230c1dc26f5b40090696000ea0a733026a3a1333909ddfc906571cdb06a3"
            hex"f1691e55c946c8f53846745392d8e0f10568133776f11b7cf0c2f350b51f31e4bb23b67e38ec0d48ebc4c989290674f465555ce47d2c08fbe51104187364b442"
            hex"063228258750461a249a2cd2707ed8b32473a7b0e0c1def0d876c97212894723ac49fb9601b7845d2907364cbabf4ccd0477095cc7d98bdbcf24a91ab6d65375"
            hex"7897bf6dddfe4fab336b2f311002aee61022f96f2422383cd306ac31fa8ad74bf8db346eb2c9a89fd7240c64bbad51a393e0903838af1aa406c0093b72e94a71"
            hex"b46521043e192896b54f558e243dd29d167879987800da7e7287a037e606eb01a7d63a3a86fa09a5987a741d41966cc52b6225581b74a813d0e317c6352befdc"
            hex"97d52733a72e5da2b297102dbd4e6bda09fb7de74a3a84985b86427283f9fdb337f3fb7f18149d1f77d2f36a95bb807ce27cd2971d0ad0757850c57ef710ff8d"
            hex"d6704f35cc60658a51c045975e89d4fd7f385d7707dc5a5121634649b6c53baa6436ea7d92956975a821c97c4b911c423b2a5d8935a9c1dbedd67de9ed7bc676"
            hex"b924fa830b1939ed22eb45e2d55d086a9d6aa00a2cafb911c9a5c6e14751d635c667bebd25b013ef99ab59851ddb3c745236cf3388f20b6f12b17172e646cc29"
            hex"f5297fea41df9f06e991a666092f1c54f9cdd54329e583d1f84da980f8f85de35138d3f8d282d599403c66f370737cf2e13533dad38f044532044e05c0266a00"
            hex"3f6b3194cd6f0c49095a745323d5ecbf4423b84bae952fb7ad51a0617f62b8b9ef481f44953428f70a10da11cdb6e68dd74d0b393f25d294a10fbe91452d6ad0"
            hex"75fa245e3db823a5a01f528a72a03c553fe5f901f00468713c183b1f23a003b1b2b01983f80cd359dadcf2256a95ae8fda5530b5ee0549ebbd24c59b9ee9fa31"
            hex"7b2277181dc45811e6b57249cea8a76b27b57f6cde5c4c543d07e4d83735b747acc4e264d2c6681b7ea03e01f78d8f412217614bf53930c7768642bc56184b84"
            hex"984bed90bd2792d811d2ac0575f594d9d0cce0b74ab4f0a2c42d167f441d078f35ddc68cd14e9d994d558004a39cea98380bd3e6ed7c"

            // zero tag
            hex"13b4020900000003a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000ca1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000da2a2a2a2a2a2a2a2"
            hex"a2a2a2a2a2a2a2a2000000000000000ea3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30000000000000000534fda2e81502746d5f2e2a9be2cef5c00068c6c00183544"
            hex"e507006130863498c5106bc2198a4fbfc662f3ccb4a5055e42f326f596cef3bbf2a6a5e263a15a4f11468e2943f8709e2f8ab9da3d75619911a72668018a9e49"
            hex"fa209c63805e015d90f638883ff7829735532b6959c2bc25e57bc45f6103ea869b900bd9f414e8e6b7558323787568188df9f2012acf650fb5ce012657642cf7"
            hex"eb52a273bb0d1d0bc27df1d15ae57f0fa8241a485609e3d561954c1cc4aa9f37f0742cd3a1eb5b2eb2bee6e779030c269a0dc58f0f139c4c690340660a2f125e"
            hex"2c3b9c20bb584301de7df405ae9f2a6457ad727e281230b172cc901c3cac5e3fb4407e3be78927f16dbf31f2e9434ca2028eba45d514fa743bf8571c64b3da6a"
            hex"dec88e6e491d679c13e4547f5432d3a5e02d34ecfe9d9b211ce85c651f32e91da5c340d177556a6a5f752a8804f17923896de358f05318c1330c7ffb62f35276"
            hex"54d3467f79e79c27ac7abfdee52804cccef00d9f4054ed9b21177309db92e1bdefe8aae436d1477cbca5d8ef95895f1e4f5109a7b4b81ccbc49a316a0ce01501"
            hex"b6a57ae700697b55dc1cca37c6533572023febf2c2a2e832afd826271d85a9ee46a4efd4fa0d07966b3ca46492a523a08d9be9cac004250bca9f1f6a9a30d73e"
            hex"5315f6c6b2c98fa173bc369307219389629041ee16ba50a58f37d80f40f2286d80e0789093a9145bd5889c2aa6bcd1849169316fb6440a628e3769980caed901"
            hex"347307e67b54b7eff95d7361c4ffdd0ed54606ea8cafca253ca23ddf8c3aa34d36621735228257cba8ae00c019a750256da2d7b6ec30d7f35f5ac39b13406483"
            hex"3baed85286612495e252dfc069e7c712904cc0ded85a4d00b40ce3e8fe3bf138a3d963c2a3d13c60a1613753dff0825fd9ebd6669c2e8dffbe69cf0e3f0f2adf"
            hex"d387cd90d5b87311202d7dce099096045350df9bba4d1a6e0e5e4a0f697cf47dec08b6c9ab4fb8c4a34cb1d917a368d35fa0c6efb98a654a4ef411af7436cd56"
            hex"4367c18170911f0ce75dc6463538ff89df019074a0e0c4bdf8fcbac1b46d8d1eed944a0314b96bbba398d30c3b6e170a78c531bb57b6c429a8cf9ec5569d0aea"
            hex"1f1d039f5dd050a17e02ee111fd3cd30d12a80f6a1b82b20956ab106433932bbffa50d4520508cc7662bec633eb7fcdb8218486279fadacff29580b4ca7f9475"
            hex"fc0d3af38c36f78c47a9db361222dd7f3438947f4893540b8e74fe7db6b2c4d720c782bd3877bbce2530dea09cbab4a03b6c89a66d036d4604bba2b944e75614"
            hex"0a599a40372983929714e13495626c0ee224e5f7320d5e93cf1b4290526f4d0919b4e9babd549d8b7996fd88f00744935c714caf0cdc26c749bb3799e134b060"
            hex"7e4d0d5c6e379929da71310ea4e58dde1ba093a2782eddf4b1824119aa78d3b8fa901758c6011420babf0c444c0915533f4c30faabb31c3601a57ba9e1f4b93a"
            hex"f59fa42158f8d122e6bba6b87c276d72636b56be32258b922a20f3f68400831f982dfbee8809787529348b1bbc641c3e6419ba3cacd010d14dcdcb2f654505c8"
            hex"b0ce7bf5e568f1a53ce66e6d425aa3ee9bf412e80f50c687144302a61cf7a3f6eaf1221dd4e9670231dcf8cde85ab278a7bc05b663cdfacbef686e22c1cec18b"
            hex"81e94d73c0453f292bf4e56bbb121b5e1cb063e311078d41433d80454f8f7c4739b85261c36bf7bf9a8ffa0f1c56a7ca045d61122d8f37ca6211ff6c4515670c"
            hex"af0ad4021792dec8d07cc23260153298eb157b766b02c77da8416d421f8eebe341392a88b1c175a1e576e5160cd20ca0962f725b2409b0729805a9da3a858f92"
            hex"9b01e385ecc2903136853d5a48cfd17f382713309968106cfc6e984e80a5f5c993c71eecc904e34ba8ba3d472f8e72f5dbc57a9ec8dd5900757442cfdc1c3d47"
            hex"dfffd67afc1f04c218a8b676496978e33dd1faa6dc80e1df4759c7ed5674f27fd7211606eedb5ace62b73359e3ac9fc9383def4cc715f233b5b6c14be02dfea6"
            hex"fe39a8819539b30327da63193401d12fd0dc276ee01a6a273bd0c14f06265fa72b5a4aebe84445ebe6d0363e866f77af9144c0c264da270380ad46c605138225"
            hex"4cdcd925da2ac7dd130abc4d77ed7c857a1bfcadf94d285db938d10e2efd159d024e723ce16399eaed2068f5cb75732ab5344652dc346313f7eb3e6d062743be"
            hex"98c25b096c14058e79055c5f0e6642454651edd51acf330b69a83a5196993f9acd05ae4a560669e027f5bb36cf110352f358c7464e8e2cda728df76038e53d7a"
            hex"68eea08b9fbd4c47773e20fc675ec1e991f24c79b5fd64a59c9538504906f3d64045e3e6cfb836d4b22fc9bbef7d246c9ed38a7f5eceb3fe5fbf6b1cfabb5085"
            hex"6d11dda9aefa25719be93a27b0a4e0b966a3c2133d92dc1da5b8da3ff2cb45e3c24a677ffcd28725d09dfa2465d5c2e80a701e3f58b0b30a32fb51a9888c4d98"
            hex"bc915b322f1326e02bf99c480554c56b527816fdd2d5a3fd4b59b7639a889d04ad82ca862a06782b5acedbc1c636dd450cc879e0b1478dc239dd06f26f25bc80"
            hex"6f82672b84a949b3b4c3fb4fabcd4ccc34936ea2a02140c0abd9e4811f49928f4c8a5498f2ce4c82aad9226c874edb020129690e38c249f1f4c0063fbbcce442"
            hex"6819faa0bbfa4c5b0fd557e835440e3bb1fb0cf93a223df20058688f6581a2b4692c8095fa16085d83407548f23c58816cbcf2ad8aba666e6b822cf2dc6ebb7a"
            hex"e5d126eca469e3b58cd198b6bddd531c0d874611621f71a1392c04a03b91d0d10936cf1a0d488170c6cef9aaa374323452a9b57a71f6ca51ed01feb7db853769"
            hex"f04515cf5ef3ce4e06036f1baf78653554339f46db72d8f5e3e87c547071cefc1e7d28e80d32c45fa99d69a58ee9e8b2608e3782a96e0db2882aba8635408a21"
            hex"f8c61989af7970ea20ae74fa7c5d184556f15fb79b40a39ee5026219f62bc674f20801a758977b71d90ec9219f43437b1c642ee80a947864e7263e5d93f3735f"
            hex"e5665a68751c475c80d5484abf87f96f560913558dba5ff8af20b6878f0cf946b3aff207646b4aff3cf2cd0de0ec3c58f72b056ea10ed60c15f6dc954facdcf1"
            hex"29eda90b7d3072f8c4c0a4eb68da4bcf8bcc21141def8e74169eaf77d4d744c24b85b46dfa5855ebb70fba1dce899ba9ac18c5a909441f38fef3c3ea1929a1cf"
            hex"61de22cb16b32123f7afbbc3d1fef0afe05c841ea5ff0740b84343ecf7a15dd24d6032af64403450fa88766f5bafe9944d6e619b203e09ab546b45d9ab46bb92"
            hex"962956335f9bb62b122ccf1f172bb7db273794cf7346331f1c1ae49491b52a106b27cabaf6ea76772df3a013052c0d165674e211be5a01427c013f8cea2c86fc"
            hex"9e38bd4425514b68a95c4b20ffc225058d9eaafe429f82711f399a72ec2bfe3159cc281a815aaaee7e51a20c5a12e6c0236dd3ee6f0e850cfdf76a50a5dd83bc"
            hex"37064ac36cfb1cfa5abdaa8fc6ee5564d995b0852344995bb8fd5ddf3364cb0004dc8501eec5e962fb595574cec5c9003c040e896468a8c4e65e99ecd8de406d"
            hex"f056e3dad35aaaec3d2e80c6929680544e921bc5410f1e79fbee8f845faae435f40fe19a2769aeb5a67635c94c918fc019975e28be6c4cb272d85d6729753540"
            hex"479084d343d2cebdf1a7e7d8abedf89a7ae5ad924381474b04c30f5c57015eb8be2528537f105a3a1bed0868134848e135c569f3b62a1c6b91c0e53706a661b5"
            hex"c954581bd1ab5e682411e6c1c6de29b86c0fc0006f14f22363c23cb3407c586a6696ccf344a53f7a9530665b8f54cee4624cb20c244c6f88c828f9ab1a251feb"
            hex"4477fc77b0555db387bf97d18da63bb871fb14b5c29a4b446738461b04b79ea37f7c211bba0ad11c943cc81789d9c35f87d52c27b67d52bc68c8ccc712ed43c1"
            hex"8cb7d56b2ea038dfb5896e645e1047287bc4b6a3801f147118267c8d04796a13da7aaad330c041c1262b7d4f686a45d472a6f1e146deadec6f074a8c9f0c834e"
            hex"dae6a4688e0ecba7a9ee6a895a7371e8e51db0a7bb0812a9d5daf3474071f0eb355568a2b5fe303d57dc691ef23f2f0a6843375467e25f517fe08af9314a1800"
            hex"c363a37bb45f1b1650b6fc191e1ff147d0d872678f55f98744c3e281b4abe4e3e899d407272c4f49c9e9c1edd82cf3ae0409a119f70328c2ad3c1eccd5dbbb9e"
            hex"133b975a8b2d3f5114c8e8bb2ab0e4906ada77807fadfc802f4a838db8c71e36a5ffcd0967282f17eb125418b5b9f6f2b28b63decafe0cce94e959a224f15457"
            hex"31486a084454897a674ce5effcecc64736e03b9ecc590b3454b9207e650712904029c293a7c2124f34acecab4efb43012292bdd9d504a376e90c7b95d61108c8"
            hex"7c9ebf0b9e4656297fb36df49a1e3ffe592dc504a036028ea0fea8ce30bf72b8162086a121875dfc033d975615362d56546ffc8e5168b3b5859e496075cab8c1"
            hex"5d479c6cf89d9df81f94745fd9ce59a135092a0b5be41949cad4bc1a80793eee221d5f1f2c283d7af92fc97cd642d4ee99d905669e64dcf6b23d0d246946e7ff"
            hex"125403c0de4ed8854014ef1dc482e415cb38e79cd804d9beb9f835dc14693d7dd1a7b45ccdbbd7307d58d7962f6e779ceecf537861a55fbc5da00e055ed951c8"
            hex"a9794e9c53a62728ea02390520ff48ec8aad134d5046551edc85d01ecaf88813e833874acc43a66c18a9d05f30ffd0b8e22d29a38ce449260e3435ad9e7b7792"
            hex"275b1ca440efa6600b29417a31fd76890fa221fa7a561760d72f67cda3490bdbbdd37521ef6a9dab226c29bf74cf83dcb01f6f22e20be26d5b0eb076dfb2953b"
            hex"0dbb84372fab8a7e902668fafc294f06563c7f0bb4e234df45bf1d6c5d1e87b8fb0930aaf32f69eda27e7ce1118bce152483fbe5f6e18d45fb70014da5cae831"
            hex"c94fba74c59eefc568f1ea4edfe1017f6a685a293b5bf338b5ee5c54eb05c3516b1dc2fdd1a3033dc90654d0c2e24733bc1960da6c54a9973212bafc2489e554"
            hex"3146d27224cee1ab7b4528cbe50c13e7c59efe39de09f40b6e9e46990b5aa8eb45df8fb08225bf6a9b25085186e8f233e560a3c300c9017a690cc9b7102948e3"
            hex"ac8863bfaea58eeb431d4ddf00e78540c2e4ed1988f3b853899dda3caa8ba8e125fc2b3ce04866d39b32bf5d30addffb8eb8a54c24da2f5cdb663bd72c626626"
            hex"44d8a49b7dd82a9349b224186b4f3459929c57d0aa749ce959fa1ed2f850761724d4644bd618425435115bd5a768b71db628f770fba7dc538d92a86191b4cdd3"
            hex"3d8ae7d39d4e8b9e3c3454bd58145333d13e95488872a3c9fa1dcfe863bb53a887f52ea2221f0c05d4b0ae52738fcffb286cfd0e67024a7c3f1623daec0abba5"
            hex"a21475049c74a31e8d30969c30d4e3a46ad74ce527155ab5adeadb6d88c4db9e940a6a2e9cfbbacbaf91a686809b8a88305790212c08eebd6b705d0070fe51c8"
            hex"5e31cdb2fe145f3994c72ddc6769d1d396549765628bc9594c3e6935470a1b72224a14a55831ebc8320f3b9b5b09cd2655e803c330ea65b8fedcf637e5f8b833"
            hex"10a8f21e25726cf30db36dc935c948c31f80470ef4db85191bfbc790d0453c0f78173b24415dfe58ee9e971db3e43c5e622d4aedb0fec46369d6bd3db180603b"
            hex"f900b87a77749b6bb74d2c3398f991d2425de8934846109f48b7ff72b958177dbf8fb4b8fd5ca35ad830992bd8bfa7acdf08804a2061c1f520b967248095a6e4"
            hex"dec70ad6d22eecccf6e0714583e16d2f1159483e601a8e1f0fa59f2d106a48cc2c444b6e94d27a6f195dfb947cea51af27169f154cd194e05de546d543ff6f35"
            hex"1d8870eea67936c428275c2cad742fe211ca744a96bdebb0310a98e685b6597af999da955f724dcc7a440d85f5e1ed2cc7c887cc2196b9838f566a305a5c6c1b"
            hex"b300538af7006b976cb96229c4a13e20ac60975296ddd573ec5069e9dfea4c6dc759d0c1be1cacecd9841c55a1adb334d8c7611078a15e59241499f9320011f2"
            hex"b2dd5246295624bab8604ecbd047d5acf06b5aea65038cf88237dabcfc96c4c6a75288c95c9a3581c980617fcc26caa303138a285cbc7692468155151608fb59"
            hex"2be542df2e330c511af1b2d6dd8e0e5d13e4aa74b79ea45f9b667476896f10e9fbe1654a5949b6283a12c84c70fc02943e12617978f54c3c0ed4da92016d4bd0"
            hex"19ac0ea7866442f1cd183118ef333843ed4ffce9b5c440cf129c52c6bd9e507c4161305f6e81834a2aabb1dc1f70a1f3649ce8806b8a6c4e67366a4116834e63"
            hex"3e01164df72f58f5a1a67d07fc73f9eaa44898f7f7d112519403a31ff6e957626d5d560880c1b5443528fe3c5ddf27309ac1139cd762a33f2c80fbe3dd6f7a1a"
            hex"3aea19306bfa256f03d4353ab96111e145fd3df0806899882ea8d4149321dcba286caab81c14a94cdda9d9d637f10eedfede3bbe7c4612ab300f014f9488ee27"
            hex"97863cdfc00c95dd0aab5058b6accf5b730f59ca8be22936341904f894b72972c015e01ead97a733b40505acf0f41a048c2587712f4d4c0add8538742330f3ed"
            hex"08de43dff54bd2b83c01a232f5dedfd5829c24bd89b7c9da9480b9a32c22af25e961c87802422d2f5a36670c9470885189eb00ba3dd83c0f67a4ba300a26ff8d"
            hex"4cd08487636e6b993cc7b5cc9e7c5f7368a7f6dbaaf7e2f5b6624ba8b9220fe543ff5bfc41ad4533cc1f767c9b460c41d5dcf56c0edd9df867fb5a140a122710"
            hex"b4c87d5634a2b163cd291a2a9f64b6d1bb038fbc60a08666cf9a1ff69e6697b313644430aa09a192fd4572ca2342d507ba5609a5867ee5c7182fb90dd8900ada"
            hex"20e1c9a54d13b08da105fdc80bf7453256afd0108bbe1a2df3e303e92dc49cccec3a8ee551406726c43b7e4b6754d04b230c0962c7386461e9373fe81f5262a5"
            hex"45a377f5c2eddb06aa54a712f6504c080e8aff268ceff0a2c42d167f441d078f35ddc68cd14e9d994d558004a39cea98380bd3e6ed7c"

            // nonzero root padding
            hex"1394020900000003a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000ca1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000da2a2a2a2a2a2a2a2"
            hex"a2a2a2a2a2a2a2a2000000000000000ea3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3010203040000000fd9d7549887f1592274e083ec9eb7265c0076742308a975ad"
            hex"01b81bfffdadfd07d42d201e018fd58bbcd36aef9eab7fc2058fc043b7770fdbac0d8a302b0ee2d68b60340e10f98c20f030b43307f0b89e2fa5fe247ba4e2a2"
            hex"4e5b1c12f4eb314e545ed5e6d03068e6e810266b43e3dfd3d16d8588462fa4321339a1227eea52de5daf6243ec2e65db77f640d3824f28a42c577fa0898f3653"
            hex"1eba08dfb52af308e4ff153f46bc7f1d025c546f843fc10da5999fe251eb6775079645ef8077d1763de4cf8c45ac150c7140eb7f527ff3ca2e6c975011e15057"
            hex"5a79a3646eed7ccae9ee8789370ea6b2857aef591e69a44c606414d433ebfdb0d187b181284d5810ea981d3c08f82bba1363f1e95838786e25ef1b7c5dc84a70"
            hex"0697b065d71fcf0001206694af1a207ae09a2c746779697c65c64d7797ad9d22d4881cec541255a80222b612342f920f91a8c847dbd340efc37eadc090082081"
            hex"c4f0d33b396854b84c52a720a237acffd1d9de319596ad5e2234e2f9c73544c1797224bc329fe88892f6d57bd03f908bf60439637a2c6523445b2ad974bcc813"
            hex"00272d57f1383505738f692148bfd1c427b98a74a2e03a58aeb3e91b1519e4dfa5bf2d70e949ebfdf068c92460a4088c86cbaa836e13b6551301bb6d5a62964b"
            hex"eb54eb5acdb892db264f8b4c2ee258fccdda6749c7d8d5f5d6bd9addc46bd15d05d20b7e518a3035da3bb4e05a57aa739a5e30081d9f2d5b6abda2d030cb48b6"
            hex"246044c1cc141cfe8431cf81c814e787904b7c79aba1fc090a4509f2babc559f9dbe6a14fa3e4226d54188f4a7637cde7f9d51c57d04c1782a3a25577d17130a"
            hex"23ae3650bcde0e40e01fcc5ac1a0da99abab9e045b7d515ade72a97d116d36934ba4fe9ebb193caea8b10b06c662169c83b7b66273d4ee0a91626858ed21aa9b"
            hex"a43b395b7f97d59d3ca340ef803bced01040b98bfe3b544e06e1757575dd4a1c17621fbfc6ae624bdcbc8887ca4befda6490076b98edf6c27a9bfca2560dce30"
            hex"b61defe87353bfd4a6a4bd41f5b544edef68cec809de6b6a4db0ddb74b847cff7b61baf7397ac96e358adb845766652572dc19d47d8b96ed40e30113411d58ca"
            hex"73822c4a62ae562dbda238e08755b4a5806236e09382aba016da0f575676ecca205c7926bd37efc1d0c93af92b89a23930af65ccd6b54b84ec9292df01aa7ea5"
            hex"0e72b0f527d135ba5dd726e4ea81a977b54d22c07df6bf32170abd64271ca236fa23656f2273105f09f1cf7874786f2facd8c9ee85da829181c9b02d9fd3fcda"
            hex"0f1c80854ab78b078f8e16ea1f8ad47e3bac746c8959bb7ab20b60f16992a5022b4734469c878e1ea7a4f8d54848cdd49196173a6e623495bd61267ba07d0bf0"
            hex"a506f8ad0cc790da74c02a11ba2c3a8c49e6c631a695e31f17cf5113987c225ec502cf6c51e82d8c0a047c897ac5aadae276b679394401b1c79d7e6109a96e28"
            hex"455690e0a8371ff318e73dbd65f91662c2ea5d1c1a025292a16a8c4db8ba89d0b6cb0daf3dd6004aaf6fa99611ba051ae83c39998e724e0ddf2963d77064378f"
            hex"a45f35f2cd5720315b8c532dc57c10b9f0a422152bbef662f0d17b7190dbc3c07f5bf2016b692db170f280c5f9a8148cf1c40f7e5a7f6ab7dc993f5d59d7afd8"
            hex"d168da58842756f0801a62d20f0846781d35c422727e71a6223c8cadd13127591b47ca06af1f22363bb69475457ac13769d53609b293a6156495c2e72a771764"
            hex"53f897edb9db365ba2dad0dcb3603f0b5aca3cab2446eaec10b78bdadedf0277b5e7054bf11b3ecdf898bec7c15042293aa53959cdd2f979b6815bf5af5c244b"
            hex"691d86fc6371e7e47e5f5ab0a605133212e9de9eb68dbefa7599a93071a27269851f11df60df85e9a49a90379b15a1ddee7ef26d098dc8f1ddad7a4f92ae8cf3"
            hex"0fff11d16284fab627b69869646386f75577c08b5bbb802d78e1edcde6c777c080b215dcfbb99fdfdc5b657dd1a0621ae6319be991924b4cf69e9a21c9f7ee29"
            hex"d2d1ee1f5a1af0f3fb60103db64823c5411af2f7b7f2b614496ccd980e96061f844692e6cecbb1807e1218c45b2c484bf46c96588c7271893da92aacac740b5b"
            hex"ba051e89f257ad1a7d6c85e2c38a4cb22a039315d3b98aec7b6a72bf08d4efb872c465f4cabd6b43f52b7971ce9d1ac58e9f757440ccd156ea40582e4218a2f3"
            hex"7e61807ba5935735d933a7d194d928809c98f740d48be48077e73f06758feec7a4e6dcad75cb0bb28ce1914d7f2ec10f0d6ed4e6a6cf0c9183dbd4fd70e93d3f"
            hex"f9a79b7d204ef6cea66dea4969c636778b51842cf2c1b4d79e4489d026fcc92af0f4fa85432444df53e24438883a9b10e1490748c2371bf3efde9cda7a57eb32"
            hex"a38da8440a5531fb3c5d3ef28e07fb21696b1c243ae7e25e8d47af4fd7a6fd67c8cd62ac4e2642cc8b5f3ebf710194e4a805fc4f161e42607bade27cc5374b4f"
            hex"53e25e1c83491cde4228f34675e9d990112ecc05577bbd0682e3fc0031647b371229d4dfa28141d3a52ad673bf8b87876540c07e68a148d6adb070740f8137d1"
            hex"268f84d9d71fa5ec442dd13f4baa5ed0250aadb8937b350dfebd59849e8e6621b6cbd4bc2bae3f94240124eb7d732f6dfdcba81188981c57f37f7463c9151b7a"
            hex"3d75d124145244cbd69a9340510e95a9fb6801a2f7fdd7c34726f2de56eb090928a41b59fa808f07b779da211b4653b8349632a1c3b9c1a240c25980eb21a039"
            hex"d54256bc4842590dd7867f33e3676ca52c61a70e02f762b0b28877ab0d283e317377247775d676c99bb165ff995e6556d07d0595e7999d127c2781b015da87c1"
            hex"e3f552ee6f0ebc404c37da652a0c021039c8c524b6ca224bd246339fbbfdb61d7f8f41ef9309facb70294410e620e64d8882d6d21de93ddb6970a924f6249ecc"
            hex"a834cf355085a321cea43e5fa5e4ed43d02196d02bf314c7ea7da733a03a10ec413e840a2bfc1529db514861c5884f6e24b812f06af71bbd61e6114c1c398ad9"
            hex"6eb5d664040d03ee96ab0b8b0943e2d7e66be811894bd43d8f7e6f23c6931c8f3c804dbb6f52e0543283cab2de99085b6fd8b109d1e3dae36f9be1e09e3d598a"
            hex"35e75215969fb4345016a8118135ca8ed2607a3c9f6a8ba7e475efb7e1a7e0e7e6a5724a8d713ac2ee51741e0eb3b087080afe6937f9043e9274ffb7843f724d"
            hex"6b117a0df8b778f3ab06294423de3edbb04c190028fde1613202ac6515985db949d07b1f2d267e17c60825883da120fc5c05569c56e22a54247f083c9cc90987"
            hex"206fa66312170184438d3616a918c52c661269db68f2c374b8e0eb35b2dd5954198cf8329402ee19acb6f4cfbe46ed72e5e279f57fce1fd14d1adcc74766156a"
            hex"58997cccf0903b5e9de096b8ff289afa0dbf9b7a36d2158d2624dc7a2c0f3ead21086c62e47d507cb5b1fec00e9f0d283a577b5eee5f320ae001d27514149fd5"
            hex"8806db2bfb5d12c43469900b3e292d320df47de3171df03a0df533bafdec9c00014a0101be8c11729215bf4c98213c7db7e2fa31638231072a5e4db1caa1353c"
            hex"8798b362658f995bcfa445a3ef8655dc474c5bc087d36b600f2a3ee750c19760e5ce423233dc029f956bad168618a39243e9dbf97a88d9d23ae9a31011efa142"
            hex"235b6a493fd54660f77924bc200d9d2c7bbe90e3dc5f4cf56af0c0915518359f224eace8ccd4c8cb7f81f05a20d4f9ddd9ff9b7785151fa4418f97082b1994d0"
            hex"1b2dbd423568203c9368d9e21e6398fc817ee9ffaafd74e943a87b3a0f332e2b896412c66ae11b0c575891d0ad8b59a17b011bb0db15080a7180523f1ea8d39f"
            hex"2c4f450e8a1a5b31aaad8277b64464f7a82030568e5a59c2999a9cb9ec5c5bb52f0801f9f3f9f370691bbf259d92b6fd07de9fd3235654468b9885d00f9b812f"
            hex"d58d573dc329435cc741713328b47b9c3a3f0ad6959085a22280ec14e9240a149fb2dc2beb7e73789fa5841361f7cff84e4e2cf779ca3a4626e76149ee628b9b"
            hex"7783ffc086c7c4042f7f3c074471a70f79cdb06027125cf6a5946b1b816613cc99428dc4867cd803d23fa0193b829b97b6b4890b883902d5b7b64276cf9361fe"
            hex"c36286bd49ac36b876470f5834d3fe1b51376852d343c6fbcd4c882cfacdd7f7f4bf8a9f8aee45da56886c427dfad4c659600775809efd8b1835c041dbbddad7"
            hex"ebbd0a0ea06ba20302db04e49137454d1a471525dd47e38f159904a66375436caf339cb6c6abe906b3bd34f4355c1b1d61c5b2ca85667bb36c0aaa159bfb58bd"
            hex"cb7e81648dedbd2f2248ecacd9b08b22b765ccd2e058ed0047ead84f63a7f74a354b3edcd22b6ece54b04d7de79ae1f7d07deab92f1bdb81e53187dada49997e"
            hex"51c0611718458e6b015dc69f37a446d5ca71acadef7124fea53f7bea8991f2e0df0e0c155e7862674178c4e50347270cff998bc7d2f770f6d3814c344b9de165"
            hex"b0d7744af07f282d4b4c8fb7be37824844f239ddb791b08b15b5b4cdda0b76ccfe673a987cccb185200816afaa65e41c5de8a3c6c9c3d6eb454e905cbb480451"
            hex"69188369963ed6e5eb4d09aab3e5e5fac006a8f36df70f3702e6c0ade9b2f44c472b37a2d4f192627a940a7ac4219d633bed2694210cb30ffd24132f66951e09"
            hex"b064c948f3aa908f9801c2d7aa195321cc4bcaebfac43657fc7bdad09423ae9b0539c8ce8b809f7e22996ebcf60492a9c5142dab2b243dcbf8e6826693886d4f"
            hex"1de650802286546afd974bdd617ce319af8a4291b1a554919029717200e27fc18ecf560bb03cec4242e9bda6eb7018358743b11c6541b414ac9d920612d12073"
            hex"9b75e74d211ed18faecb2206b04fd3e42ee45e5463d17ffcdf1a3702759d6c2fce0f68ca35a7d7309009c9c32811d386ecade531d31c084a9a7d2f2d34431d01"
            hex"9305204403419160dcb98d3b8d2deb69719657d8a62868a3d89370f36ec91f40e0bf7f8aa5159a503692705d85d150ff7b079ad86be8e168f9fd1cfc2c9229cc"
            hex"04f912e1393a36f12c3ee9aa6e27d306614eb6265dc88c8421442cbba7f7d99876982ecee403c2e506f355159f16bbf1de88a950360d61c7b6025ad37fb8c0b5"
            hex"d6ef20392570ec7c1faa61ceed2be6874257db85598df0ec0da73da0d20c62b7607d3d7e33b38d802d08f29de845105b90c91bd3135224972d65e5e362558c6d"
            hex"45af392617d713e449c285d867af95b1c368d342f79f2fda31fe39e85d56729bbba1e8566e0cf5f63dbbbd51fbe4425fbdc05e48f7c49cbccef7e585823f09c4"
            hex"9150db42bff7a5d2fc6876c8f37302fbdf9a77570e536af1c183745bd3dc168a601f521e1e7b8ead9ea98a0228ee084d199359a12a28e4b2a9f5c5e8680da3b2"
            hex"fc88df9d5d31ba3d0e43b854e8a7c0377d81d86a55a423930d40d87f78ae257e5eecfa7b2d34dcf9afc834eedc64d11858ac50bb88a30e42961d2f9bd3760282"
            hex"edc403988a01758eabdb0dd744623eb8b05ff4068369b0b215833c8e231afa7a2f9215b4aff6dadd8f885bda8bbae24f52781436258cc80c7a9ed8086ccdd5de"
            hex"b0ce309f88b32859e1ae5a27a2ccbaeeb7776b307305fed77a3c404f67f0270e5d6a602fd7ed8ab630d65f01a4b3d7bc91d2f172696a1b912755c4559d56fb6c"
            hex"ce543ddc884a691dcea39c963decacb7196696d9836e6c7757ba71003cceb25a23410219c3e846f7f842ebdfcbb1525efb5de4f01ffc554c207b3b1d8244f6dc"
            hex"1164e07816bcbf6c16d5e44a763d6f8e6b709a44b35d058e9fc6e96dd51b08bdeaf141cf00ffa51e80982be9bcce703544491ef3904b99216c1f464cc51326ce"
            hex"55073ed05c89f53ccbcc450b749e6b35a0cb120482ff23e68ba9d8450b4402056cde6cdfb9f03dd49ef63a0df8c185a2eb4bd3893e4992ffddbec26c01095864"
            hex"eafabe79d75e622fcf50a4a9446b766aad003f528f1258d69508b3a40c402ca136941fd6fcef5bae58319ce45d6b401889693b6756ad09d59c72bcd856336d4b"
            hex"e51dab5cc008a6f02476292d80a94e3df6f3023653ef0a942ac3058b8c192bbf2d89410c0b0e7f31293d5b1d05aae3494e81ab052ca0186d705719f6a1378075"
            hex"901da6681d9738e7bfc9fceabe83f310f96fd84503d9082b159db43d65f70ba9f3d7cc9c02a66f890c7cacc3dae3b9a45487132121e0ea7b339c188cd0d128ad"
            hex"c8b41382bb0cf3193d6066508a62e16b22d34b8eeca6414eea892e36effd3ba5a750c00b50f85724cca43741c5ff671f40eb96628d1fc8f22929936f9d4b86ea"
            hex"125f36a283c046a11a704ab2f00957d517425cc128d1a019caa6f9a3cf529c131f2c94be9ec6d4609d3b1872e74cda893ca2da8d76abd2ccb50789e58f78a19d"
            hex"755a93b43a02ee4bfc450426a9a73cf8463208bc9bd728c9e556dfe18215e7ab81cf52ef1325d53b972eb35228adf290056da7b53ad420f714f189f4380ec8c5"
            hex"9aa59b9a607b8ab7d9848de7d861977d259e59507ebc4a3262032353dcc606f753582a3288ed6dbb34518cffc9f97a8eb6201862e061cff314bde1f51cf6e4a0"
            hex"d0590b693e63cd742a99b9fb1569fbc84c047199c73f56cab6617f8895d4accb7276925adce1cfc1e3b99c5d34329b70d1c3966e16e78c9e9e34f51fc603d3d1"
            hex"249fd2e1970d9cd4bee511bb9ec77383a1f2406d78cd40df46a2f1a81287974f6ff0f6fceadf613a1e7a50ea5f507d72d14fcd1b2a4eb21a294b37064521468a"
            hex"6f3f13a0e5248513b8f0850823f492b6205567e4b286ee003134ae4b19d4c29f105336424aa7a654935ce4fd2b98779330f5bfdc20b13528d906cde2c7ee958d"
            hex"3500e1aecc4b5daef1712e7636c3aa706eba585822374369751ededc07e16f2a9934af6939482f14b0157df456b8a51f621948c71a754cda342ca6b73bdeb7d6"
            hex"13773df712350aa17dfc7a2451437f134627cd58c701";
    }
}
