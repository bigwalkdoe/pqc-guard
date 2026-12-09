use tree_sitter::Parser;

fn parse(language: tree_sitter::Language, source: &str) -> tree_sitter::Tree {
    let mut parser = Parser::new();
    parser.set_language(&language).expect("grammar ABI");
    parser.parse(source, None).expect("parse")
}

#[test]
fn pinned_grammars_parse_go_python_rust() {
    let go = parse(
        tree_sitter_go::LANGUAGE.into(),
        "package main\nfunc f() { rsa.GenerateKey(nil, 2048) }\n",
    );
    assert!(!go.root_node().has_error());

    let py = parse(
        tree_sitter_python::LANGUAGE.into(),
        "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(key_size=2048)\n",
    );
    assert!(!py.root_node().has_error());

    let rs = parse(
        tree_sitter_rust::LANGUAGE.into(),
        "fn f() { let _ = rsa::RsaPrivateKey::new(&mut rng, 2048); }\n",
    );
    assert!(!rs.root_node().has_error());
}
