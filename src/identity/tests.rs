mod go_module_identity_tests {
    use super::super::{Claim, Identity, Values, go_module};
    use crate::value_key;

    fn go_values(prefix: &str, module: &serde_json::Value) -> Values {
        let mut v = Values::default();
        v.insert(
            &format!("{prefix}.go"),
            serde_json::json!({ "module": module }),
        );
        v
    }

    #[test]
    fn go_main_module_names_an_unlabelled_binary() {
        let values = go_values(
            "pe",
            &serde_json::json!({"path": "github.com/gitleaks/gitleaks", "version": "v8.18.0"}),
        );
        let mut id = Identity::default();
        go_module(value_key!("pe.go"), &values, &mut id);
        assert_eq!(id.project.unwrap().value, "github.com/gitleaks/gitleaks");
        assert_eq!(id.version.unwrap().value, "v8.18.0");
    }

    #[test]
    fn go_main_module_yields_to_a_version_resource() {
        let values = go_values(
            "elf",
            &serde_json::json!({"path": "example.com/tool", "version": "(devel)"}),
        );
        let mut id = Identity {
            project: Some(Claim::claimed("Acme Suite", "pe.version.product_name")),
            ..Identity::default()
        };
        go_module(value_key!("elf.go"), &values, &mut id);
        assert_eq!(id.project.unwrap().value, "Acme Suite");
        assert!(id.version.is_none(), "`(devel)` is not a version");
    }
}

mod container_identity_tests {
    use super::super::{Identity, Values, dmg, iso, tar};

    fn values_from(pairs: &[(&str, serde_json::Value)]) -> Values {
        let mut v = Values::default();
        for (k, val) in pairs {
            v.insert(k, val.clone());
        }
        v
    }

    #[test]
    fn iso_volume_descriptor_becomes_identity() {
        let values = values_from(&[
            ("iso.volume_id", serde_json::json!("DESKTOP")),
            ("iso.publisher_id", serde_json::json!("ACME LTD")),
            ("iso.preparer_id", serde_json::json!("SHOULD NOT WIN")),
            ("iso.builder", serde_json::json!("imgburn")),
            ("iso.application_id", serde_json::json!("SHOULD NOT WIN")),
            (
                "iso.udf.implementation_id",
                serde_json::json!("*UDF LV Info"),
            ),
        ]);
        let mut id = Identity::default();
        iso(&values, &mut id);
        assert_eq!(id.name.unwrap().value, "DESKTOP");
        // Publisher outranks preparer; the normalized builder outranks the raw
        // application field it was derived from.
        assert_eq!(id.organization.unwrap().value, "ACME LTD");
        assert_eq!(id.producer.unwrap().value, "imgburn");
        assert_eq!(
            id.unique_ids
                .get("udf_implementation_id")
                .map(String::as_str),
            Some("*UDF LV Info")
        );
    }

    #[test]
    fn iso_preparer_stands_in_only_without_a_publisher() {
        let values = values_from(&[("iso.preparer_id", serde_json::json!("PREPARER"))]);
        let mut id = Identity::default();
        iso(&values, &mut id);
        assert_eq!(id.organization.unwrap().value, "PREPARER");
    }

    #[test]
    fn dmg_does_not_invent_a_producer_from_the_hfs_mount_signature() {
        // `HFSJ` / `10.0` are HFS+ lastMountedVersion values, not tools;
        // mapping the field would fabricate a confident `producer`.
        let values = values_from(&[("dmg.volume.last_mounted_version", serde_json::json!("HFSJ"))]);
        let mut id = Identity::default();
        dmg(&values, &mut id);
        assert!(id.producer.is_none(), "{:?}", id.producer);
    }

    #[test]
    fn tar_owner_names_become_builder_parties_without_generic_accounts() {
        let values = values_from(&[
            (
                "archive.builder.unames",
                serde_json::json!(["jenkins", "root"]),
            ),
            (
                "archive.builder.gnames",
                serde_json::json!(["staff", "devs"]),
            ),
        ]);
        let mut id = Identity::default();
        tar(&values, &mut id);
        let names: Vec<_> = id
            .authors
            .iter()
            .filter_map(|p| p.name.as_deref())
            .collect();
        assert_eq!(names, vec!["jenkins", "devs"]);
        assert!(
            id.authors
                .iter()
                .all(|p| p.role == crate::output::PartyRole::Builder)
        );
    }

    #[test]
    #[ignore = "wall-clock bound; run with --ignored"]
    fn many_tar_owner_names_are_deduplicated_in_linear_time() {
        // Checking each name against every party already recorded would make
        // an archive with 100k distinct owners quadratic.
        let names: Vec<String> = (0..50_000).map(|i| format!("user{i}")).collect();
        let values = values_from(&[
            ("archive.builder.unames", serde_json::json!(names)),
            ("archive.builder.gnames", serde_json::json!(names)),
        ]);
        let mut id = Identity::default();
        let started = std::time::Instant::now();
        tar(&values, &mut id);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(id.authors.len(), 50_000);
        assert_eq!(id.authors[0].source, "archive.builder.unames");
    }
}

mod android_identity_tests {
    use super::super::{Identity, Values, apk_android};

    fn values_from(pairs: &[(&str, serde_json::Value)]) -> Values {
        let mut v = Values::default();
        for (k, val) in pairs {
            v.insert(k, val.clone());
        }
        v
    }

    #[test]
    fn package_is_the_identifier_and_inline_label_is_the_name() {
        let values = values_from(&[
            ("android.package", serde_json::json!("com.example.app")),
            ("android.app_label", serde_json::json!("Ameli")),
            ("android.version_name", serde_json::json!("1.2.3")),
        ]);
        let mut id = Identity::default();
        apk_android(&values, &mut id);
        assert_eq!(id.identifier.unwrap().value, "com.example.app");
        assert_eq!(id.name.unwrap().value, "Ameli");
        assert_eq!(id.version.unwrap().value, "1.2.3");
    }

    #[test]
    fn an_unresolved_resource_reference_is_not_a_name() {
        // Most manifests store the label as a pointer into resources.arsc.
        let values = values_from(&[
            ("android.package", serde_json::json!("com.example.app")),
            ("android.app_label", serde_json::json!("@0x7f0c0043")),
        ]);
        let mut id = Identity::default();
        apk_android(&values, &mut id);
        assert!(id.name.is_none(), "{:?}", id.name);
        // The package still identifies it.
        assert_eq!(id.identifier.unwrap().value, "com.example.app");
    }
}

mod description_tests {
    use super::super::{FileType, MAX_DESCRIPTION, Values, derive};

    fn describe(file_type: FileType, key: &str, text: &str) -> Option<(String, String)> {
        let mut values = Values::default();
        values.insert(key, serde_json::json!(text));
        derive(file_type, b"", &values)
            .description
            .map(|c| (c.value, c.source))
    }

    #[test]
    fn package_self_description_is_a_claim_with_its_source() {
        let mut values = Values::default();
        values.insert("npm.name", serde_json::json!("@acme/cli-win32-x64"));
        values.insert(
            "npm.description",
            serde_json::json!("Sandbox CLI core binary for Windows x64"),
        );
        let id = derive(FileType::Npm, b"", &values);
        let c = id.description.expect("description");
        assert_eq!(c.value, "Sandbox CLI core binary for Windows x64");
        assert_eq!(c.source, "npm.description");
        assert!(!c.verified);
    }

    #[test]
    fn each_format_contributes_its_own_field() {
        for (file_type, key) in [
            (FileType::PackageJson, "npm.description"),
            (FileType::Whl, "whl.description"),
            (FileType::PythonSdist, "python.description"),
            (FileType::Crate, "crate.description"),
            (FileType::Gem, "gem.description"),
            (FileType::Nupkg, "nupkg.description"),
            (FileType::Vsix, "vsix.description"),
            (FileType::Crx, "crx.description"),
            (FileType::Xpi, "xpi.description"),
            (FileType::Deb, "deb.description"),
            (FileType::Rpm, "rpm.description"),
            (FileType::ApkAlpine, "apk.description"),
            (FileType::Pe, "pe.version.description"),
        ] {
            assert_eq!(
                describe(file_type, key, "does a thing"),
                Some(("does a thing".into(), key.into())),
                "{key}"
            );
        }
    }

    #[test]
    fn whitespace_is_collapsed_and_placeholders_dropped() {
        assert_eq!(
            describe(
                FileType::Nupkg,
                "nupkg.description",
                "  Line one.\n\t  Line two.  "
            )
            .map(|(v, _)| v),
            Some("Line one. Line two.".into())
        );
        assert_eq!(
            describe(FileType::PythonSdist, "python.description", "UNKNOWN"),
            None
        );
        assert_eq!(describe(FileType::Npm, "npm.description", " \n "), None);
    }

    #[test]
    fn binaries_claim_their_copyright_notice() {
        let mut values = Values::default();
        values.insert(
            "pe.version.copyright",
            serde_json::json!("Copyright (C)  2024\tTencent."),
        );
        let c = derive(FileType::Pe, b"", &values)
            .copyright
            .expect("PE copyright");
        assert_eq!(
            (c.value.as_str(), c.source.as_str(), c.verified),
            ("Copyright (C) 2024 Tencent.", "pe.version.copyright", false)
        );

        let mut values = Values::default();
        values.insert(
            "macho.info_plist",
            serde_json::json!({
                "CFBundleGetInfoString": "1.0, Copyright Acme",
                "NSHumanReadableCopyright": "© 2024 Acme Inc.",
            }),
        );
        let c = derive(FileType::MachO, b"", &values)
            .copyright
            .expect("Mach-O copyright");
        assert_eq!(c.value, "© 2024 Acme Inc.");
        assert_eq!(c.source, "macho.info_plist.NSHumanReadableCopyright");

        let mut values = Values::default();
        values.insert("pe.version.copyright", serde_json::json!("  "));
        assert!(derive(FileType::Pe, b"", &values).copyright.is_none());
    }

    #[test]
    fn long_descriptions_are_cut_to_a_sentence() {
        let exact = "é".repeat(MAX_DESCRIPTION);
        assert_eq!(
            describe(FileType::Npm, "npm.description", &exact).map(|(v, _)| v),
            Some(exact.clone()),
            "a description at the limit is kept whole"
        );
        let long = format!("{exact}x");
        let (cut, _) = describe(FileType::Npm, "npm.description", &long).expect("cut");
        assert_eq!(cut.chars().count(), MAX_DESCRIPTION);
        assert!(cut.ends_with('…'));
    }
}

mod lnk_identity_tests {
    use super::super::{FileType, Values, derive};

    /// The tracker's NetBIOS name is reported once, as `machine_id`, and
    /// not repeated under another key.
    #[test]
    fn tracker_machine_name_is_reported_once() {
        let mut values = Values::default();
        values.insert(
            "lnk.tracker",
            serde_json::json!({"machine_id": "build-host-01", "mac_address": "22:33:44:55:66:77"}),
        );
        values.insert(
            "lnk.volume",
            serde_json::json!({"serial": 3_405_691_582u64, "name": "DATA"}),
        );
        let ids = derive(FileType::Lnk, b"", &values).unique_ids;
        let keys: Vec<&str> = ids.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "lnk_volume_label",
                "lnk_volume_serial",
                "mac_address",
                "machine_id"
            ]
        );
        assert_eq!(ids["machine_id"], "build-host-01");
        assert_eq!(ids["lnk_volume_serial"], "3405691582");
    }
}

mod trust_tests {
    use super::super::{FileType, Trust, Values, derive};
    use serde_json::{Value as JsonValue, json};

    fn pe_trust(signature: JsonValue) -> Trust {
        let mut values = Values::default();
        values.insert("pe.signatures", JsonValue::Array(vec![signature]));
        derive(FileType::Pe, &[], &values).trust
    }

    /// A code-signing leaf's published signature: its EKU names
    /// `codeSigning`, as every vendor code-signing certificate's does, and
    /// its issuing CA's key verifiably signed it.
    fn signature(o: &str, cn: &str, verified: bool, anchor: Option<&str>) -> JsonValue {
        let mut sig = json!({
            "subject": format!("CN={cn},O={o}"),
            "issuer": "CN=Some CA",
            "verified": verified,
            "digest_matches": true,
            "eku_code_signing": true,
            "chain_sha256": ["11", "22"],
        });
        if let Some(anchor) = anchor {
            sig["chain_anchor"] = json!(anchor);
        }
        sig
    }

    /// Thumbprints of the real chain over macOS system binaries: the
    /// `macOS Software Signing` leaf, `Apple Code Signing Certification
    /// Authority`, and `Apple Root CA`.
    const APPLE_SYSTEM_CHAIN: [&str; 3] = [
        "1ee9d45f25111c924aa3ad69f3fffe5da5ac3691bbb2a1a48d85fad1863eade1",
        "76843e4c6e3acb216134a57ba8aff512e394672b3966b996da80f009ee7b4645",
        "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
    ];

    /// Apple's own signature, as on a system binary: the leaf under Apple's
    /// code-signing CA.
    fn apple_platform(verified: bool, anchor: Option<&str>) -> JsonValue {
        let mut sig = signature("Apple Inc.", "Software Signing", verified, anchor);
        sig["chain_sha256"] = json!(APPLE_SYSTEM_CHAIN);
        sig
    }

    /// Apple's code-signing CA was reissued under one name. Binaries signed
    /// under the 2011 certificate are as much Apple's as those under the 2017
    /// one, and a same-named CA with another thumbprint is neither.
    #[test]
    fn both_apple_code_signing_cas_are_platform() {
        let mut sig = apple_platform(true, Some("apple"));
        // The chain over MRT 92 and LLDB's debugserver.
        sig["chain_sha256"] = json!([
            "d84db96af8c2e60ac4c851a21ec460f6f84e0235beb17d24a78712b9b021ed57",
            "5bdab1288fc16892fef50c658db54f1e2e19cf8f71cc55f77de2b95e051e2562",
            APPLE_SYSTEM_CHAIN[2],
        ]);
        assert_eq!(macho_trust(0, Some(sig.clone())), Trust::Platform);
        sig["chain_sha256"][1] = json!("22");
        assert_eq!(macho_trust(0, Some(sig)), Trust::CaSigned);
    }

    /// A certificate names its issuer, and anyone minting one chooses that
    /// name. Only a verified link to an issuer's key (`chain_sha256` past the
    /// leaf) makes a signature CA-signed; a leaf naming a CA that never
    /// signed it vouches for itself.
    #[test]
    fn an_issuer_name_without_a_verified_link_is_self_signed() {
        for o in ["Example", "Microsoft Corporation"] {
            let mut sig = signature(o, "x", true, None);
            sig["issuer"] = json!("CN=DigiCert Trusted G4 Code Signing CA");
            sig["chain_sha256"] = json!(["11"]);
            assert_eq!(pe_trust(sig.clone()), Trust::SelfSigned, "{o}");
            sig.as_object_mut().unwrap().remove("chain_sha256");
            assert_eq!(pe_trust(sig), Trust::SelfSigned, "{o} without a chain");
        }
        assert_eq!(
            pe_trust(signature("Example", "x", true, None)),
            Trust::CaSigned
        );
    }

    /// Names in a certificate are the signer's to choose; without a
    /// verified signature they establish nothing.
    #[test]
    fn unverified_signature_is_unverified_whatever_it_names() {
        for o in ["Applebee's", "Microsoft Corporation", "Apple Inc."] {
            assert_eq!(pe_trust(signature(o, "x", false, None)), Trust::Unverified);
        }
        let mut unsupported = signature("Microsoft Corporation", "x", true, Some("microsoft"));
        unsupported["verified"] = JsonValue::Null;
        assert_eq!(pe_trust(unsupported), Trust::Unverified);
    }

    /// A verified signature naming a vendor, by a chain that does not end
    /// at that vendor's root, is just CA-signed.
    #[test]
    fn vendor_names_need_the_vendor_anchor() {
        assert_eq!(
            pe_trust(signature("Microsoft Corporation", "x", true, None)),
            Trust::CaSigned
        );
        assert_eq!(
            pe_trust(signature("Microsoft Corporation", "x", true, Some("apple"))),
            Trust::CaSigned
        );
        assert_eq!(
            pe_trust(signature("Applebee's", "x", true, Some("apple"))),
            Trust::CaSigned
        );
        assert_eq!(
            pe_trust(signature(
                "Microsoft Corporation",
                "x",
                true,
                Some("microsoft")
            )),
            Trust::Platform
        );
        assert_eq!(
            pe_trust(apple_platform(true, Some("apple"))),
            Trust::Platform
        );
    }

    /// Apple's root also issues the developer CAs, whose leaves carry the
    /// organization the account holder registered, and the Mac App Store
    /// CA, whose `Apple Inc.` leaf re-signs every store app. Only a chain
    /// through Apple's own code-signing CA is Apple's platform signature;
    /// `O=Apple Inc.` under any other intermediate is a CA's customer.
    #[test]
    fn apple_platform_needs_apples_code_signing_ca() {
        let wwdr_g5 = "53fd008278e5a595fe1e908ae9c5e5675f26243264a5a6438c023e3ce2870760";
        for (cn, chain) in [
            (
                "Apple Development: Apple Inc. (TEAM123)",
                ["11", "22", APPLE_SYSTEM_CHAIN[2]],
            ),
            (
                "Apple Mac OS Application Signing",
                ["11", wwdr_g5, APPLE_SYSTEM_CHAIN[2]],
            ),
        ] {
            let mut sig = signature("Apple Inc.", cn, true, Some("apple"));
            sig["chain_sha256"] = json!(chain);
            assert_eq!(pe_trust(sig.clone()), Trust::CaSigned, "{cn}");
            assert_eq!(macho_trust(0xe, Some(sig)), Trust::CaSigned, "{cn}");
        }
        // The code-signing CA must be the leaf's own issuer, not a
        // certificate further up.
        let mut sig = apple_platform(true, Some("apple"));
        sig["chain_sha256"] = json!(["11", "22", APPLE_SYSTEM_CHAIN[1], APPLE_SYSTEM_CHAIN[2]]);
        assert_eq!(pe_trust(sig), Trust::CaSigned);
    }

    /// A vendor root also issues TLS, mail and timestamping certificates; a
    /// leaf under it that is not for code signing signs code as any CA's
    /// customer would, not as the vendor.
    #[test]
    fn vendor_tiers_need_the_code_signing_purpose() {
        for (o, cn, anchor) in [
            ("Microsoft Corporation", "x", "microsoft"),
            ("Apple Inc.", "Software Signing", "apple"),
            (
                "Example",
                "Developer ID Application: Example (TEAM123)",
                "apple",
            ),
        ] {
            let mut sig = signature(o, cn, true, Some(anchor));
            sig["eku_code_signing"] = json!(false);
            assert_eq!(pe_trust(sig.clone()), Trust::CaSigned, "{o}");
            sig.as_object_mut().unwrap().remove("eku_code_signing");
            assert_eq!(pe_trust(sig), Trust::CaSigned, "{o} without an EKU");
        }
    }

    #[test]
    fn developer_id_needs_the_apple_anchor() {
        let cn = "Developer ID Application: Example (TEAM123)";
        assert_eq!(
            pe_trust(signature("Example", cn, true, Some("apple"))),
            Trust::DeveloperId
        );
        assert_eq!(
            pe_trust(signature("Example", cn, true, None)),
            Trust::CaSigned
        );
    }

    /// A Microsoft signature grafted from another binary verifies, but its
    /// image hash is not this file's. Neither a mismatch nor a missing
    /// comparison lets it vouch for the file.
    #[test]
    fn grafted_signature_does_not_vouch_for_the_file() {
        let microsoft = || signature("Microsoft Corporation", "x", true, Some("microsoft"));
        let mut grafted = microsoft();
        grafted["digest_matches"] = json!(false);
        assert_eq!(pe_trust(grafted.clone()), Trust::Unverified);
        let mut unchecked = microsoft();
        unchecked.as_object_mut().unwrap().remove("digest_matches");
        assert_eq!(pe_trust(unchecked), Trust::Unverified);
        assert_eq!(pe_trust(microsoft()), Trust::Platform);

        let mut values = Values::default();
        values.insert("pe.signatures", JsonValue::Array(vec![grafted]));
        let id = derive(FileType::Pe, &[], &values);
        assert_eq!(id.organization.map(|o| o.verified), Some(false));
    }

    /// Nothing checks a cabinet's content against its signature's digest.
    #[test]
    fn cabinet_signatures_stay_unverified() {
        let mut values = Values::default();
        values.insert(
            "cab.signatures",
            JsonValue::Array(vec![signature(
                "Microsoft Corporation",
                "x",
                true,
                Some("microsoft"),
            )]),
        );
        assert_eq!(derive(FileType::Cab, &[], &values).trust, Trust::Unverified);
    }

    /// An APK's v1 signature block signs only its `.SF` file. A block and
    /// `.SF` copied out of another app verify perfectly over an archive they
    /// say nothing about; only `digest_matches` — the `.SF` binding the
    /// manifest and the manifest every member — ties them to this one.
    #[test]
    fn apk_v1_signatures_stay_unverified() {
        let mut grafted = signature("Google Inc.", "Android", true, None);
        grafted["digest_matches"] = json!(false);
        let mut unchecked = grafted.clone();
        unchecked.as_object_mut().unwrap().remove("digest_matches");
        let mut published = grafted.clone();
        published["verified"] = json!(false);
        for sig in [grafted, unchecked, published] {
            let mut values = Values::default();
            values.insert("android.signatures", JsonValue::Array(vec![sig]));
            let id = derive(FileType::ApkAndroid, &[], &values);
            assert_eq!(id.trust, Trust::Unverified);
            assert_eq!(id.organization.map(|o| o.verified), Some(false));
            assert_eq!(
                id.signer.and_then(|s| s.organization).as_deref(),
                Some("Google Inc.")
            );
        }
    }

    /// An Alpine package's `.SIGN.*` member is a name in a tarball: nothing
    /// checks the signature, so it vouches for no one.
    #[test]
    fn alpine_signing_members_are_not_verification() {
        let mut values = Values::default();
        values.insert("apk.name", json!("musl"));
        values.insert(
            "apk.signing_keys",
            json!([".SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"]),
        );
        let id = derive(FileType::ApkAlpine, &[], &values);
        assert_eq!(id.trust, Trust::Unsigned);
        assert!(id.signer.is_none() && id.organization.is_none());
    }

    /// A v1 signature whose `.SF` binds the manifest and whose manifest
    /// binds every member vouches for this archive.
    #[test]
    fn a_bound_apk_v1_signature_verifies_its_signer() {
        let mut values = Values::default();
        values.insert(
            "android.signatures",
            JsonValue::Array(vec![signature("Example Corp", "Android", true, None)]),
        );
        let id = derive(FileType::ApkAndroid, &[], &values);
        assert_eq!(id.trust, Trust::CaSigned);
        assert_eq!(id.organization.map(|o| o.verified), Some(true));
    }

    /// An installer package's and an add-on's signer is proven only when
    /// the signature binds this archive (`digest_matches`): the xar TOC
    /// checksum is this TOC's hash, the XPI `.SF` binds the manifest and
    /// the manifest every member.
    #[test]
    fn package_signers_need_their_archive_binding() {
        for (file_type, key) in [
            (FileType::PkgMacos, "xar.signatures"),
            (FileType::Xpi, "xpi.signatures"),
        ] {
            for (digest_matches, trust) in [(true, Trust::CaSigned), (false, Trust::Unverified)] {
                let mut sig = signature("Example Corp", "Example", true, None);
                sig["digest_matches"] = json!(digest_matches);
                let mut values = Values::default();
                values.insert(key, JsonValue::Array(vec![sig]));
                let id = derive(file_type, &[], &values);
                assert_eq!(id.trust, trust, "{key}");
                assert_eq!(id.organization.map(|o| o.verified), Some(digest_matches));
                assert_eq!(
                    id.signer.map(|s| s.source),
                    Some(format!("{key}[0]")),
                    "{key}"
                );
            }
        }
    }

    /// A `Developer ID Installer` leaf carries Apple's package-signing EKU
    /// instead of `codeSigning`; under Apple's root it is Developer ID, and
    /// under any other chain the EKU is just a name.
    #[test]
    fn developer_id_installer_is_developer_id_under_apples_root() {
        let installer = |anchor: Option<&str>| {
            let mut sig = signature(
                "Example Corp",
                "Developer ID Installer: Example Corp (TEAMID1234)",
                true,
                anchor,
            );
            sig["eku_code_signing"] = json!(false);
            sig["extended_key_usage"] = json!(["1.2.840.113635.100.4.13"]);
            let mut values = Values::default();
            values.insert("xar.signatures", JsonValue::Array(vec![sig]));
            derive(FileType::PkgMacos, &[], &values).trust
        };
        assert_eq!(installer(Some("apple")), Trust::DeveloperId);
        assert_eq!(installer(Some("microsoft")), Trust::CaSigned);
        assert_eq!(installer(None), Trust::CaSigned);
    }

    fn macho_trust(platform: u64, cms: Option<JsonValue>) -> Trust {
        let mut values = Values::default();
        values.insert("macho.code_signature.cdhash", json!("00"));
        values.insert("macho.code_signature.code_pages_verified", json!(true));
        values.insert("macho.code_signature.platform", json!(platform));
        if let Some(cms) = cms {
            values.insert("macho.code_signature.cms", cms);
        }
        derive(FileType::MachO, &[], &values).trust
    }

    /// Any binary can set the CodeDirectory's platform byte; only Apple's
    /// verified signature over that CodeDirectory makes it a system binary.
    #[test]
    fn platform_byte_alone_is_not_system() {
        let apple = apple_platform;
        assert_eq!(macho_trust(0xe, None), Trust::Unverified);
        assert_eq!(
            macho_trust(0xe, Some(apple(false, Some("apple")))),
            Trust::Unverified
        );
        assert_eq!(macho_trust(0xe, Some(apple(true, None))), Trust::CaSigned);
        assert_eq!(
            macho_trust(0xe, Some(apple(true, Some("apple")))),
            Trust::System
        );
        assert_eq!(
            macho_trust(0, Some(apple(true, Some("apple")))),
            Trust::Platform
        );
    }

    /// The CodeDirectory's identifier is proven only by a CMS signature that
    /// verified over it, not by one merely being present.
    #[test]
    fn code_directory_claims_are_verified_only_by_a_verified_cms() {
        for verified in [false, true] {
            let mut values = Values::default();
            values.insert("macho.code_signature.code_pages_verified", json!(true));
            values.insert("macho.code_signature.identifier", json!("com.example.tool"));
            values.insert(
                "macho.code_signature.cms",
                signature("Example", "x", verified, None),
            );
            let id = derive(FileType::MachO, &[], &values);
            assert_eq!(id.identifier.unwrap().verified, verified);
        }
    }

    /// Apple's genuine CodeDirectory and signature, lifted onto other code:
    /// the CMS verifies over the CodeDirectory, but the pages it hashes are
    /// not this file's. Nor does a missing page check, an unbound
    /// entitlements blob, or an alternate CodeDirectory asserting another
    /// identity let the signature vouch for the file.
    #[test]
    fn code_directory_must_hash_to_this_files_code() {
        let apple = apple_platform(true, Some("apple"));
        let trust = |edit: &dyn Fn(&mut Values)| {
            let mut values = Values::default();
            values.insert("macho.code_signature.cdhash", json!("00"));
            values.insert("macho.code_signature.identifier", json!("com.apple.ls"));
            values.insert("macho.code_signature.platform", json!(0xe));
            values.insert("macho.code_signature.cms", apple.clone());
            values.insert("macho.code_signature.code_pages_verified", json!(true));
            edit(&mut values);
            let id = derive(FileType::MachO, &[], &values);
            (id.trust, id.identifier.map(|c| c.verified))
        };
        assert_eq!(trust(&|_| {}), (Trust::System, Some(true)));
        let unbound = [
            ("macho.code_signature.code_pages_verified", json!(false)),
            ("macho.code_signature.special_slots_verified", json!(false)),
            (
                "macho.code_signature.code_directories_consistent",
                json!(false),
            ),
        ];
        for (key, value) in unbound {
            let got = trust(&|v: &mut Values| v.insert(key, value.clone()));
            assert_eq!(got, (Trust::Unverified, Some(false)), "{key}");
        }
        let unchecked = trust(&|v: &mut Values| {
            *v = Values::from_json(json!({"macho": {"code_signature": {
                "cdhash": "00", "platform": 14, "cms": apple.clone(),
            }}}));
        });
        assert_eq!(unchecked.0, Trust::Unverified);
    }

    /// Ad hoc claims integrity, so it needs the page hashes to match too.
    #[test]
    fn ad_hoc_needs_matching_pages() {
        for (pages, want) in [(true, Trust::AdHoc), (false, Trust::Unverified)] {
            let mut values = Values::default();
            values.insert("macho.code_signature.cdhash", json!("00"));
            values.insert("macho.code_signature.flags", json!(["ad_hoc"]));
            values.insert("macho.code_signature.code_pages_verified", json!(pages));
            assert_eq!(derive(FileType::MachO, &[], &values).trust, want);
        }
    }
}
