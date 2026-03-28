package com.example.rsatool;

import org.w3c.dom.Document;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.StringReader;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;

public class RsaXmlKeyService {
    public String publicKeyToXml(PublicKey key) {
        RSAPublicKey rsaKey = (RSAPublicKey) key;
        return "<RSAKeyValue>\n" +
                "  <Modulus>" + toBase64(rsaKey.getModulus()) + "</Modulus>\n" +
                "  <Exponent>" + toBase64(rsaKey.getPublicExponent()) + "</Exponent>\n" +
                "</RSAKeyValue>\n";
    }

    public String privateKeyToXml(PrivateKey key) {
        RSAPrivateCrtKey rsaKey = (RSAPrivateCrtKey) key;
        return "<RSAKeyValue>\n" +
                "  <Modulus>" + toBase64(rsaKey.getModulus()) + "</Modulus>\n" +
                "  <Exponent>" + toBase64(rsaKey.getPublicExponent()) + "</Exponent>\n" +
                "  <P>" + toBase64(rsaKey.getPrimeP()) + "</P>\n" +
                "  <Q>" + toBase64(rsaKey.getPrimeQ()) + "</Q>\n" +
                "  <DP>" + toBase64(rsaKey.getPrimeExponentP()) + "</DP>\n" +
                "  <DQ>" + toBase64(rsaKey.getPrimeExponentQ()) + "</DQ>\n" +
                "  <InverseQ>" + toBase64(rsaKey.getCrtCoefficient()) + "</InverseQ>\n" +
                "  <D>" + toBase64(rsaKey.getPrivateExponent()) + "</D>\n" +
                "</RSAKeyValue>\n";
    }

    public PublicKey publicKeyFromXml(String xml) throws Exception {
        Document document = parseXml(xml);
        BigInteger modulus = fromBase64(readTag(document, "Modulus"));
        BigInteger exponent = fromBase64(readTag(document, "Exponent"));
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, exponent);
        return keyFactory.generatePublic(spec);
    }

    public KeyPair keyPairFromPrivateXml(String xml) throws Exception {
        Document document = parseXml(xml);
        BigInteger modulus = fromBase64(readTag(document, "Modulus"));
        BigInteger exponent = fromBase64(readTag(document, "Exponent"));
        BigInteger p = fromBase64(readTag(document, "P"));
        BigInteger q = fromBase64(readTag(document, "Q"));
        BigInteger dp = fromBase64(readTag(document, "DP"));
        BigInteger dq = fromBase64(readTag(document, "DQ"));
        BigInteger inverseQ = fromBase64(readTag(document, "InverseQ"));
        BigInteger d = fromBase64(readTag(document, "D"));

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        RSAPublicKeySpec publicSpec = new RSAPublicKeySpec(modulus, exponent);
        RSAPrivateCrtKeySpec privateSpec = new RSAPrivateCrtKeySpec(modulus, exponent, d, p, q, dp, dq, inverseQ);
        PublicKey publicKey = keyFactory.generatePublic(publicSpec);
        PrivateKey privateKey = keyFactory.generatePrivate(privateSpec);
        return new KeyPair(publicKey, privateKey);
    }

    private Document parseXml(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(xml)));
    }

    private String readTag(Document document, String tagName) {
        NodeList nodes = document.getElementsByTagName(tagName);
        if (nodes.getLength() == 0) {
            throw new IllegalArgumentException("XML tag not found: " + tagName);
        }
        return nodes.item(0).getTextContent().trim();
    }

    private String toBase64(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getEncoder().encodeToString(bytes);
    }

    private BigInteger fromBase64(String text) {
        byte[] bytes = Base64.getDecoder().decode(text);
        return new BigInteger(1, bytes);
    }
}
