<?php

namespace OneLogin\Saml2\Tests;

use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use OneLogin\Saml2\ValidationError;
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use DOMDocument;
use DOMXPath;
use Exception;

/**
 * Unit tests for Utils class
 *
 * @backupStaticAttributes enabled
 */
class UtilsTest extends \PHPUnit\Framework\TestCase
{
    use EncryptedNameIdTrait;

    /**
     * Tests the loadXML method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::loadXML
     */
    public function testLoadXML()
    {
        $dom = new DOMDocument();

        $metadataUnloaded = '<xml><EntityDescriptor>';
        try {
            $res1 = Utils::loadXML($dom, $metadataUnloaded);
            $this->assertFalse($res1);
        } catch (\Exception $e) {
            $this->assertEquals('DOMDocument::loadXML(): Premature end of data in tag EntityDescriptor line 1 in Entity, line: 1', $e->getMessage());
        }

        $metadataInvalid = file_get_contents(TEST_ROOT .'/data/metadata/noentity_metadata_settings1.xml');
        $res2 = Utils::loadXML($dom, $metadataInvalid);
        $this->assertTrue($res2 instanceof DOMDocument);

        $metadataOk = file_get_contents(TEST_ROOT .'/data/metadata/metadata_settings1.xml');
        $res3 = Utils::loadXML($dom, $metadataOk);
        $this->assertTrue($res3 instanceof DOMDocument);
    }

    /**
     * Tests the loadXML method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::loadXML
     */
    public function testXMLAttacks()
    {
        $dom = new DOMDocument();

        $attackXXE = '<?xml version="1.0" encoding="ISO-8859-1"?>
                      <!DOCTYPE foo [
                      <!ELEMENT foo ANY >
                      <!ENTITY xxe SYSTEM "file:///etc/passwd" >]><foo>&xxe;</foo>';
        try {
            Utils::loadXML($dom, $attackXXE);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertEquals('Detected use of DOCTYPE/ENTITY in XML, disabled to prevent XXE/XEE attacks', $e->getMessage());
        }

        $xmlWithDTD = '<?xml version="1.0"?>
                          <!DOCTYPE results [
                            <!ELEMENT results (result+)>
                            <!ELEMENT result (#PCDATA)>
                          ]>
                          <results>
                            <result>test</result>
                          </results>';
        try {
            $res2 = Utils::loadXML($dom, $xmlWithDTD);
            $this->assertFalse($res2);
        } catch (Exception $e) {
            $this->assertEquals('Detected use of DOCTYPE/ENTITY in XML, disabled to prevent XXE/XEE attacks', $e->getMessage());
        }

        $attackXEE = '<?xml version="1.0"?>
                      <!DOCTYPE results [<!ENTITY harmless "completely harmless">]>
                      <results>
                        <result>This result is &harmless;</result>
                      </results>';
        try {
            $res3 = Utils::loadXML($dom, $attackXEE);
            $this->assertFalse($res3);
        } catch (Exception $e) {
            $this->assertEquals('Detected use of DOCTYPE/ENTITY in XML, disabled to prevent XXE/XEE attacks', $e->getMessage());
        }

        $attackXEEutf16 = mb_convert_encoding(
            '<?xml version="1.0" encoding="UTF-16"?>
                      <!DOCTYPE results [<!ENTITY harmless "completely harmless">]>
                      <results>
                        <result>This result is &harmless;</result>
                      </results>',
            'UTF-16'
        );
        try {
            $res4 = Utils::loadXML($dom, $attackXEEutf16);
            $this->assertFalse($res4);
        } catch (Exception $e) {
            $this->assertEquals('Detected use of DOCTYPE/ENTITY in XML, disabled to prevent XXE/XEE attacks', $e->getMessage());
        }
    }

    /**
     * Tests the validateXML method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::validateXML
     */
    public function testValidateXML()
    {
        $metadataUnloaded = '<xml><EntityDescriptor>';
        $this->assertEquals(Utils::validateXML($metadataUnloaded, 'saml-schema-metadata-2.0.xsd'), 'unloaded_xml');

        $metadataInvalid = file_get_contents(TEST_ROOT .'/data/metadata/noentity_metadata_settings1.xml');
        $this->assertEquals(Utils::validateXML($metadataInvalid, 'saml-schema-metadata-2.0.xsd'), 'invalid_xml');

        $metadataExpired = file_get_contents(TEST_ROOT .'/data/metadata/expired_metadata_settings1.xml');
        $res = Utils::validateXML($metadataExpired, 'saml-schema-metadata-2.0.xsd');
        $this->assertTrue($res instanceof DOMDocument);

        $metadataOk = file_get_contents(TEST_ROOT .'/data/metadata/metadata_settings1.xml');
        $res2 = Utils::validateXML($metadataOk, 'saml-schema-metadata-2.0.xsd');
        $this->assertTrue($res2 instanceof DOMDocument);

        $metadataBadOrder = file_get_contents(TEST_ROOT .'/data/metadata/metadata_bad_order_settings1.xml');
        $res3 = Utils::validateXML($metadataBadOrder, 'saml-schema-metadata-2.0.xsd');
        $this->assertFalse($res3 instanceof DOMDocument);

        $metadataSigned = file_get_contents(TEST_ROOT .'/data/metadata/signed_metadata_settings1.xml');
        $res4 = Utils::validateXML($metadataSigned, 'saml-schema-metadata-2.0.xsd');
        $this->assertTrue($res4 instanceof DOMDocument);

        $dom = new DOMDocument();
        Utils::loadXML($dom, $metadataOk);
        $res5 = Utils::validateXML($dom, 'saml-schema-metadata-2.0.xsd');
        $this->assertTrue($res5 instanceof DOMDocument);
    }

    /**
     * Tests that the validateXML method of the Utils accepts the XML Encryption 1.1
     * parameters of rsa-oaep, such as xenc11:MGF, and still rejects unknown ones
     *
     * @covers OneLogin\Saml2\Utils::validateXML
     */
    public function testValidateXMLEncryption11()
    {
        $mgf1sha256 = 'http://www.w3.org/2009/xmlenc11#mgf1sha256';
        $assertion = '<saml:Assertion xmlns:saml="' . Constants::NS_SAML . '" ID="_a1" Version="2.0" IssueInstant="2014-03-31T18:23:24Z">'
            . '<saml:Issuer>http://idp.example.com/</saml:Issuer>'
            . '</saml:Assertion>';
        $encryptedData = $this->encryptForSP($assertion, XMLSecurityKey::RSA_OAEP, null, false, XMLSecurityKey::AES128_GCM, array(XMLSecurityDSig::SHA256, $mgf1sha256));
        $this->assertStringContainsString('<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="' . $mgf1sha256 . '"/>', $encryptedData);

        $response = '<samlp:Response xmlns:samlp="' . Constants::NS_SAMLP . '" xmlns:saml="' . Constants::NS_SAML . '" ID="_r1" Version="2.0" IssueInstant="2014-03-31T18:23:24Z">'
            . '<saml:Issuer>http://idp.example.com/</saml:Issuer>'
            . '<samlp:Status><samlp:StatusCode Value="' . Constants::STATUS_SUCCESS . '"/></samlp:Status>'
            . '<saml:EncryptedAssertion>' . $encryptedData . '</saml:EncryptedAssertion>'
            . '</samlp:Response>';
        $this->assertInstanceOf(DOMDocument::class, Utils::validateXML($response, 'saml-schema-protocol-2.0.xsd'));

        $unknown = str_replace('<xenc11:MGF ', '<xenc11:Unknown ', $response);
        $this->assertSame('invalid_xml', Utils::validateXML($unknown, 'saml-schema-protocol-2.0.xsd'));

        $metadata = '<md:EntityDescriptor xmlns:md="' . Constants::NS_MD . '" entityID="http://sp.example.com/">'
            . '<md:SPSSODescriptor protocolSupportEnumeration="' . Constants::NS_SAMLP . '">'
            . '<md:KeyDescriptor use="encryption">'
            . '<ds:KeyInfo xmlns:ds="' . Constants::NS_DS . '"><ds:KeyName>sp</ds:KeyName></ds:KeyInfo>'
            . '<md:EncryptionMethod Algorithm="' . XMLSecurityKey::RSA_OAEP . '">'
            . '<ds:DigestMethod xmlns:ds="' . Constants::NS_DS . '" Algorithm="' . XMLSecurityDSig::SHA256 . '"/>'
            . '<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="' . $mgf1sha256 . '"/>'
            . '</md:EncryptionMethod>'
            . '</md:KeyDescriptor>'
            . '<md:AssertionConsumerService Binding="' . Constants::BINDING_HTTP_POST . '" Location="http://sp.example.com/acs" index="1"/>'
            . '</md:SPSSODescriptor>'
            . '</md:EntityDescriptor>';
        $this->assertInstanceOf(DOMDocument::class, Utils::validateXML($metadata, 'saml-schema-metadata-2.0.xsd'));
    }

    /**
     * Tests the formatCert method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::formatCert
     */
    public function testFormatCert()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings2.php';

        $settings = new Settings($settingsInfo);

        $cert = $settingsInfo['idp']['x509cert'];
        $this->assertStringNotContainsString('-----BEGIN CERTIFICATE-----', $cert);
        $this->assertStringNotContainsString('-----END CERTIFICATE-----', $cert);
        $this->assertEquals(strlen($cert), 860);

        $formatedCert1 = Utils::formatCert($cert);
        $this->assertStringContainsString('-----BEGIN CERTIFICATE-----', $formatedCert1);
        $this->assertStringContainsString('-----END CERTIFICATE-----', $formatedCert1);

        $formatedCert2 = Utils::formatCert($cert, true);
        $this->assertEquals($formatedCert1, $formatedCert2);


        $formatedCert3 = Utils::formatCert($cert, false);
        $this->assertStringNotContainsString('-----BEGIN CERTIFICATE-----', $formatedCert3);
        $this->assertStringNotContainsString('-----END CERTIFICATE-----', $formatedCert3);
        $this->assertEquals(strlen($cert), 860);


        $cert2 = $settingsInfo['sp']['x509cert'];
        $this->assertStringNotContainsString('-----BEGIN CERTIFICATE-----', $cert);
        $this->assertStringNotContainsString('-----END CERTIFICATE-----', $cert);
        $this->assertEquals(strlen($cert), 860);

        $formatedCert4 = Utils::formatCert($cert);
        $this->assertStringContainsString('-----BEGIN CERTIFICATE-----', $formatedCert4);
        $this->assertStringContainsString('-----END CERTIFICATE-----', $formatedCert4);

        $formatedCert5 = Utils::formatCert($cert, true);
        $this->assertEquals($formatedCert4, $formatedCert5);


        $formatedCert6 = Utils::formatCert($cert, false);
        $this->assertStringNotContainsString('-----BEGIN CERTIFICATE-----', $formatedCert6);
        $this->assertStringNotContainsString('-----END CERTIFICATE-----', $formatedCert6);
        $this->assertEquals(strlen($cert2), 860);

        $cert = file_get_contents(TEST_ROOT.'/certs/with.comment.crt');
        $formatedCert7 = Utils::formatCert($cert, true);
        $this->assertStringContainsString('-----BEGIN CERTIFICATE-----', $formatedCert7);
        $this->assertStringContainsString('-----END CERTIFICATE-----', $formatedCert7);
        $this->assertStringNotContainsString('comments', $formatedCert7);
    }

    /**
     * Tests the formatPrivateKey method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::formatPrivateKey
     */
    public function testFormatPrivateKey()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings2.php';

        $settings = new Settings($settingsInfo);

        $key = $settingsInfo['sp']['privateKey'];

        $this->assertStringNotContainsString('-----BEGIN RSA PRIVATE KEY-----', $key);
        $this->assertStringNotContainsString('-----END RSA PRIVATE KEY-----', $key);
        $this->assertEquals(strlen($key), 816);

        $formatedKey1 = Utils::formatPrivateKey($key);
        $this->assertStringContainsString('-----BEGIN RSA PRIVATE KEY-----', $formatedKey1);
        $this->assertStringContainsString('-----END RSA PRIVATE KEY-----', $formatedKey1);

        $formatedKey2 = Utils::formatPrivateKey($key, true);
        $this->assertEquals($formatedKey1, $formatedKey2);


        $formatedKey3 = Utils::formatPrivateKey($key, false);

        $this->assertStringNotContainsString('-----BEGIN RSA PRIVATE KEY-----', $formatedKey3);
        $this->assertStringNotContainsString('-----END RSA PRIVATE KEY-----', $formatedKey3);
        $this->assertEquals(strlen($key), 816);
    }

    /**
     * Tests the redirect method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::redirect
     */
    public function testRedirect()
    {
        $_SERVER['HTTP_HOST'] = 'example.com';
        // Check relative and absolute
        $hostname = Utils::getSelfHost();
        $url = "http://$hostname/example";
        $url2 = '/example';
        $targetUrl = Utils::redirect($url, array(), true);
        $targetUrl2 = Utils::redirect($url2, array(), true);

        $this->assertEquals($targetUrl, $targetUrl2);

        // Check that accept http/https and reject other protocols
        $url3 = "https://$hostname/example?test=true";
        $url4 = "ftp://$hostname/example";

        $targetUrl3 = Utils::redirect($url3, array(), true);

        try {
            $targetUrl4 = Utils::redirect($url4, array(), true);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Redirect to invalid URL', $e->getMessage());
        }

        // Review parameter prefix
        $parameters1 = array('value1' => 'a');

        $targetUrl5 = Utils::redirect($url, $parameters1, true);
        $this->assertEquals("http://$hostname/example?value1=a", $targetUrl5);

        $targetUrl6 = Utils::redirect($url3, $parameters1, true);
        $this->assertEquals("https://$hostname/example?test=true&value1=a", $targetUrl6);

        // Review parameters
        $parameters2 = array(
            'alphavalue' => 'a',
            'numvalue' => array('1', '2'),
            'testing' => null,
        );

        $targetUrl7 = Utils::redirect($url, $parameters2, true);
        $this->assertEquals("http://$hostname/example?alphavalue=a&numvalue[]=1&numvalue[]=2&testing", $targetUrl7);

        $parameters3 = array(
            'alphavalue' => 'a',
            'emptynumvaluelist' => array(),
            'numvaluelist' => array(''),
        );

        $targetUrl8 = Utils::redirect($url, $parameters3, true);
        $this->assertEquals("http://$hostname/example?alphavalue=a&numvaluelist[]=", $targetUrl8);
    }

    /**
     * @covers OneLogin\Saml2\Utils::setSelfHost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetselfhost()
    {
        $_SERVER['HTTP_HOST'] = 'example.org';
        $this->assertEquals('example.org', Utils::getSelfHost());

        Utils::setSelfHost('example.com');
        $this->assertEquals('example.com', Utils::getSelfHost());
    }

    /**
     * @covers OneLogin\Saml2\Utils::setProxyVars()
     * @covers OneLogin\Saml2\Utils::getProxyVars()
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testProxyvars()
    {
        $this->assertFalse(Utils::getProxyVars());

        Utils::setProxyVars(true);
        $this->assertTrue(Utils::getProxyVars());

        $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
        $_SERVER['SERVER_PORT'] = '80';

        $this->assertTrue(Utils::isHTTPS());

        Utils::setProxyVars(false);
        $this->assertFalse(Utils::isHTTPS());
    }

    /**
     * Tests the getSelfHost method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getSelfHost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetselfhost()
    {
        if (function_exists('gethostname')) {
            $hostname = gethostname();
        } else {
            $hostname = php_uname("n");
        }

        $this->assertEquals($hostname, Utils::getSelfHost());

        $_SERVER['SERVER_NAME'] = 'example.com';
        $this->assertEquals('example.com', Utils::getSelfHost());

        $_SERVER['HTTP_HOST'] = 'example.org';
        $this->assertEquals('example.org', Utils::getSelfHost());

        $_SERVER['HTTP_HOST'] = 'example.org:443';
        $this->assertEquals('example.org', Utils::getSelfHost());

        $_SERVER['HTTP_HOST'] = 'example.org:ok';
        $this->assertEquals('example.org', Utils::getSelfHost());

        $_SERVER['HTTP_X_FORWARDED_HOST'] = 'example.net';
        $this->assertNotEquals('example.net', Utils::getSelfHost());

        Utils::setProxyVars(true);
        $this->assertEquals('example.net', Utils::getSelfHost());
    }

    /**
     * The X-Forwarded-Host header of a chain of proxies can be a list of values separated by commas: the host
     * is the first one, without the spaces around it
     *
     * @covers OneLogin\Saml2\Utils::getSelfHost
     * @covers OneLogin\Saml2\Utils::getSelfURLhost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfHostWithAListOfValues()
    {
        Utils::setProxyVars(true);
        $cases = array(
            'sp.example.com,proxy.internal' => 'sp.example.com',
            'sp.example.com, proxy.internal' => 'sp.example.com',
            'sp.example.com , proxy.internal' => 'sp.example.com',
            ' sp.example.com , proxy.internal ' => 'sp.example.com',
            'sp.example.com:8443, proxy.internal' => 'sp.example.com',
            'sp.example.com' => 'sp.example.com',
            ' sp.example.com ' => 'sp.example.com',
        );
        foreach ($cases as $header => $expected) {
            $_SERVER['HTTP_X_FORWARDED_HOST'] = $header;
            $this->assertSame($expected, Utils::getSelfHost(), "X-Forwarded-Host: '$header'");
        }

        // The three headers of a chain of proxies, with spaces around the values
        $_SERVER['HTTP_X_FORWARDED_HOST'] = 'sp.example.com , proxy.internal';
        $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https , http';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = '8443 , 80';
        $this->assertSame('https://sp.example.com:8443', Utils::getSelfURLhost());
    }

    /**
     * Tests the isHTTPS method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::isHTTPS
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testisHTTPS()
    {
        $this->assertFalse(Utils::isHTTPS());

        $_SERVER['HTTPS'] = 'on';
        $this->assertTrue(Utils::isHTTPS());

        unset($_SERVER['HTTPS']);
        $this->assertFalse(Utils::isHTTPS());
        $_SERVER['HTTP_HOST'] = 'example.com:443';
        $this->assertTrue(Utils::isHTTPS());
    }

    /**
     * @covers OneLogin\Saml2\Utils::getSelfURLhost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetselfurlhostdoubleport()
    {
        Utils::setProxyVars(true);
        $_SERVER['HTTP_HOST'] = 'example.com:8080';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = 82;
        $this->assertEquals('http://example.com:82', Utils::getSelfURLhost());

        $_SERVER['HTTP_HOST'] = 'example.com:ok';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = 82;
        $this->assertEquals('http://example.com:82', Utils::getSelfURLhost());
    }

    /**
     * @covers OneLogin\Saml2\Utils::getSelfPort
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetselfPort()
    {
        $this->assertNull(Utils::getSelfPort());

        $_SERVER['HTTP_HOST'] = 'example.org:ok';
        $this->assertNull(Utils::getSelfPort());

        $_SERVER['HTTP_HOST'] = 'example.org:8080';
        $this->assertSame(8080, Utils::getSelfPort());

        $_SERVER["SERVER_PORT"] = 80;
        $this->assertSame(80, Utils::getSelfPort());

        $_SERVER["HTTP_X_FORWARDED_PORT"] = 443;
        $this->assertSame(80, Utils::getSelfPort());

        Utils::setProxyVars(true);
        $this->assertSame(443, Utils::getSelfPort());

        Utils::setSelfPort(8080);
        $this->assertSame(8080, Utils::getSelfPort());
    }

    /**
     * getSelfPort returns an integer (or null) whatever the type of the value that it reads.
     * The values of $_SERVER are strings, but the port can also be an integer (setSelfPort(443),
     * or code that sets it at $_SERVER), and a value that is not a port number is not a port
     *
     * @covers OneLogin\Saml2\Utils::getSelfPort
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfPortReturnsAnInteger()
    {
        $valid = array(
            array('80', 80),
            array(80, 80),
            array('443', 443),
            array(443, 443),
            array('8080', 8080),
            array(8080, 8080),
            array(' 8443 ', 8443),
            array('1', 1),
            array('65535', 65535),
        );
        $invalid = array('', ' ', '0', 0, '-1', '65536', '99999999999999999999', 'abc', '443abc', '443.5', '1e3', '0x1bb');

        // Where the port is read from
        $sources = array(
            'SERVER_PORT' => function ($port) {
                $_SERVER['SERVER_PORT'] = $port;
            },
            'X-Forwarded-Port' => function ($port) {
                Utils::setProxyVars(true);
                $_SERVER['HTTP_X_FORWARDED_PORT'] = $port;
            },
            'Host header' => function ($port) {
                $_SERVER['HTTP_HOST'] = 'example.org:' . $port;
            },
            'setSelfPort' => function ($port) {
                Utils::setSelfPort($port);
            },
        );
        $reset = function () {
            unset($_SERVER['SERVER_PORT'], $_SERVER['HTTP_X_FORWARDED_PORT'], $_SERVER['HTTP_HOST']);
            Utils::setBaseURL(null);
            Utils::setProxyVars(false);
        };

        foreach ($sources as $name => $setPort) {
            foreach ($valid as $case) {
                list($port, $expected) = $case;
                $reset();
                $setPort($port);
                $this->assertSame($expected, Utils::getSelfPort(), "$name: " . var_export($port, true));
            }
            foreach ($invalid as $port) {
                $reset();
                $setPort($port);
                $this->assertNull(Utils::getSelfPort(), "$name: " . var_export($port, true));
            }
        }
    }

    /**
     * The X-Forwarded-Port header of a chain of proxies can be a list of values separated by commas:
     * the port is the first one (as the host of X-Forwarded-Host and the protocol of X-Forwarded-Proto).
     * Only the first value counts: it is not replaced by the next one when it is not a port. In the other
     * sources a list is not a port.
     *
     * @covers OneLogin\Saml2\Utils::getSelfPort
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfPortWithAListOfValues()
    {
        Utils::setProxyVars(true);
        $cases = array(
            '8443, 80' => 8443,
            '8443,80' => 8443,
            ' 8443 , 80 ' => 8443,
            '443, 8443' => 443,
            '80,443' => 80,
            '8443' => 8443,
            'abc, 443' => null,
            ', 443' => null,
            '0, 443' => null,
        );
        foreach ($cases as $header => $expected) {
            $_SERVER['HTTP_X_FORWARDED_PORT'] = $header;
            $this->assertSame($expected, Utils::getSelfPort(), "X-Forwarded-Port: '$header'");
        }

        $_SERVER['HTTP_X_FORWARDED_PORT'] = 8443;
        $this->assertSame(8443, Utils::getSelfPort());

        // A list in the other sources is not a port
        Utils::setProxyVars(false);
        unset($_SERVER['HTTP_X_FORWARDED_PORT']);
        $_SERVER['SERVER_PORT'] = '8443, 80';
        $this->assertNull(Utils::getSelfPort());
        unset($_SERVER['SERVER_PORT']);
        Utils::setSelfPort('8443, 80');
        $this->assertNull(Utils::getSelfPort());
        Utils::setSelfPort(null);

        // The header is ignored when the proxy vars are not enabled
        $_SERVER['SERVER_PORT'] = '8080';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = '8443, 80';
        $this->assertSame(8080, Utils::getSelfPort());
    }

    /**
     * The URL of the host does not have the port when it is the default one of HTTP or HTTPS,
     * whether the port is an integer or a string (the strings come from $_SERVER and from the
     * base URL), and it has the port when it is another one
     *
     * @covers OneLogin\Saml2\Utils::getSelfURLhost
     * @covers OneLogin\Saml2\Utils::getSelfURLNoQuery
     * @covers OneLogin\Saml2\Utils::getSelfRoutedURLNoQuery
     * @covers OneLogin\Saml2\Utils::getSelfURL
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfURLhostWithAPortOfAnyType()
    {
        Utils::setSelfHost('example.test');

        $cases = array(
            array('https', 443, 'https://example.test'),
            array('https', '443', 'https://example.test'),
            array('http', 80, 'http://example.test'),
            array('http', '80', 'http://example.test'),
            array('https', 8443, 'https://example.test:8443'),
            array('https', '8443', 'https://example.test:8443'),
            array('http', 8080, 'http://example.test:8080'),
            array('http', '8080', 'http://example.test:8080'),
            // A value that is not a port is not added to the URL
            array('https', 'abc', 'https://example.test'),
            array('https', '443abc', 'https://example.test'),
        );
        foreach ($cases as $case) {
            list($protocol, $port, $expected) = $case;
            Utils::setSelfProtocol($protocol);
            Utils::setSelfPort($port);
            $this->assertSame($expected, Utils::getSelfURLhost(), $protocol . ' ' . var_export($port, true));
        }

        // The port of the request, or the one that a proxy sends
        Utils::setSelfProtocol('https');
        Utils::setSelfPort(null);
        foreach (array(443, '443') as $port) {
            $_SERVER['SERVER_PORT'] = $port;
            $this->assertSame('https://example.test', Utils::getSelfURLhost(), 'SERVER_PORT ' . var_export($port, true));
        }
        foreach (array(8443, '8443') as $port) {
            $_SERVER['SERVER_PORT'] = $port;
            $this->assertSame('https://example.test:8443', Utils::getSelfURLhost(), 'SERVER_PORT ' . var_export($port, true));
        }

        Utils::setProxyVars(true);
        $_SERVER['SERVER_PORT'] = '8080';
        foreach (array(443, '443') as $port) {
            $_SERVER['HTTP_X_FORWARDED_PORT'] = $port;
            $this->assertSame('https://example.test', Utils::getSelfURLhost(), 'X-Forwarded-Port ' . var_export($port, true));
        }
        Utils::setProxyVars(false);

        // The URLs that are compared with the one that the IdP sent (the Destination, #661)
        Utils::setSelfProtocol('https');
        Utils::setSelfPort(443);
        $_SERVER['REQUEST_URI'] = '/admin/saml/acs?x=1';
        $_SERVER['QUERY_STRING'] = 'x=1';
        $_SERVER['SCRIPT_NAME'] = '/admin/saml/acs';
        unset($_SERVER['PATH_INFO']);
        $this->assertSame('https://example.test/admin/saml/acs', Utils::getSelfURLNoQuery());
        $this->assertSame('https://example.test/admin/saml/acs', Utils::getSelfRoutedURLNoQuery());
        $this->assertSame('https://example.test/admin/saml/acs?x=1', Utils::getSelfURL());
    }

    /**
     * The protocol is https when the port is 443, whatever the type of the port
     *
     * @covers OneLogin\Saml2\Utils::getSelfProtocol
     * @covers OneLogin\Saml2\Utils::isHTTPS
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfProtocolWithAPortOfAnyType()
    {
        foreach (array(443, '443') as $port) {
            $_SERVER['SERVER_PORT'] = $port;
            $this->assertSame('https', Utils::getSelfProtocol(), 'SERVER_PORT ' . var_export($port, true));
            $this->assertTrue(Utils::isHTTPS());
        }
        foreach (array(80, '80', 8443, '8443', 'abc') as $port) {
            $_SERVER['SERVER_PORT'] = $port;
            $this->assertSame('http', Utils::getSelfProtocol(), 'SERVER_PORT ' . var_export($port, true));
            $this->assertFalse(Utils::isHTTPS());
        }

        unset($_SERVER['SERVER_PORT']);
        foreach (array(443, '443') as $port) {
            Utils::setSelfPort($port);
            $this->assertSame('https', Utils::getSelfProtocol(), 'setSelfPort ' . var_export($port, true));
        }
    }

    /**
     * @covers OneLogin\Saml2\Utils::setSelfProtocol
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetselfprotocol()
    {
        $this->assertFalse(Utils::isHTTPS());

        Utils::setSelfProtocol('https');
        $this->assertTrue(Utils::isHTTPS());
    }

    /**
     * A bool is accepted by setSelfProtocol too (setSelfProtocol($isSecure)): true is https, and false
     * is ignored as any empty value, so the protocol is guessed
     *
     * @covers OneLogin\Saml2\Utils::setSelfProtocol
     * @covers OneLogin\Saml2\Utils::getSelfProtocol
     * @covers OneLogin\Saml2\Utils::isHTTPS
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetSelfProtocolWithABool()
    {
        Utils::setSelfProtocol(true);
        $this->assertSame('https', Utils::getSelfProtocol());
        $this->assertTrue(Utils::isHTTPS());

        Utils::setSelfProtocol(false);
        $this->assertSame('http', Utils::getSelfProtocol());
        $this->assertFalse(Utils::isHTTPS());
        $_SERVER['HTTPS'] = 'on';
        $this->assertSame('https', Utils::getSelfProtocol());
        $this->assertTrue(Utils::isHTTPS());
    }

    /**
     * Checks the protocol and isHTTPS when the value comes from the header that a proxy sends and when the
     * application sets it, and that the toolkit does not raise any PHP error with it
     *
     * @param mixed  $value            The value of the protocol
     * @param string $expectedProtocol The protocol that is expected
     * @param bool   $expectedIsHttps  The value of isHTTPS that is expected
     * @param string $name             The name of the case
     */
    private function assertSelfProtocol($value, $expectedProtocol, $expectedIsHttps, $name)
    {
        $reset = function () {
            Utils::setBaseURL(null);
            Utils::setProxyVars(false);
            unset($_SERVER['HTTP_X_FORWARDED_PROTO']);
        };
        $protocol = function () {
            return array(Utils::getSelfProtocol(), Utils::isHTTPS());
        };
        $expected = array($expectedProtocol, $expectedIsHttps);

        // The protocol that a proxy sends
        $reset();
        Utils::setProxyVars(true);
        $_SERVER['HTTP_X_FORWARDED_PROTO'] = $value;
        $this->assertSame($expected, $this->withPhpErrorsAsExceptions($protocol), "X-Forwarded-Proto: $name");

        // The protocol that the application sets
        $reset();
        Utils::setSelfProtocol($value);
        $this->assertSame($expected, $this->withPhpErrorsAsExceptions($protocol), "setSelfProtocol: $name");

        $reset();
    }

    /**
     * A value that is not a string is not a protocol: it is http, and the toolkit does not raise any PHP
     * error with it (the protocol that comes from $_SERVER is a string, but the one that the application
     * sets can be anything)
     *
     * @covers OneLogin\Saml2\Utils::getSelfProtocol
     * @covers OneLogin\Saml2\Utils::isHTTPS
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfProtocolWithAValueThatIsNotAString()
    {
        $values = array(
            'false' => false,
            'integer' => 443,
            'zero' => 0,
            'float' => 1.5,
            'object' => new \stdClass(),
            'object with __toString' => new \SplFileInfo('https'),
        );
        foreach ($values as $name => $value) {
            $this->assertSelfProtocol($value, 'http', false, $name);
        }

        // Control: a string is the protocol
        $this->assertSelfProtocol('https', 'https', true, 'https');
        $this->assertSelfProtocol('http', 'http', false, 'http');
    }

    /**
     * When the value is an array (the values of a header, as PSR-7 returns them) the protocol is the first one
     *
     * @covers OneLogin\Saml2\Utils::getSelfProtocol
     * @covers OneLogin\Saml2\Utils::isHTTPS
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfProtocolWithAnArray()
    {
        $this->assertSelfProtocol(array('https'), 'https', true, 'one value');
        $this->assertSelfProtocol(array('http'), 'http', false, 'one value, http');
        $this->assertSelfProtocol(array('https', 'http'), 'https', true, 'the first value is https');
        $this->assertSelfProtocol(array('http', 'https'), 'http', false, 'only the first value is used');
        $this->assertSelfProtocol(array('proto' => 'https'), 'https', true, 'the first value of an associative array');

        // The first value has to be a string, as any other value
        $this->assertSelfProtocol(array(), 'http', false, 'empty array');
        $this->assertSelfProtocol(array(443), 'http', false, 'the first value is an integer');
        $this->assertSelfProtocol(array(array('https')), 'http', false, 'the first value is an array');
        $this->assertSelfProtocol(array(new \SplFileInfo('https')), 'http', false, 'the first value is an object');
        $this->assertSelfProtocol(array(443, 'https'), 'http', false, 'an https value after the first one');
    }

    /**
     * When the value is a list of values separated by commas (the header of a chain of proxies, as
     * X-Forwarded-Host) the protocol is the first one
     *
     * @covers OneLogin\Saml2\Utils::getSelfProtocol
     * @covers OneLogin\Saml2\Utils::isHTTPS
     * @covers OneLogin\Saml2\Utils::getSelfURLhost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfProtocolWithAListOfValues()
    {
        $this->assertSelfProtocol('https,http', 'https', true, 'https first');
        $this->assertSelfProtocol('https, http', 'https', true, 'a space after the comma');
        $this->assertSelfProtocol(' https , http ', 'https', true, 'spaces around the values');
        $this->assertSelfProtocol('http,https', 'http', false, 'only the first value is used');
        $this->assertSelfProtocol('http, https, https', 'http', false, 'only the first value is used, three values');
        $this->assertSelfProtocol(array('https,http'), 'https', true, 'a list inside an array');
        $this->assertSelfProtocol('https', 'https', true, 'one value');

        // The same chain of proxies in the headers of the request: protocol, host and port
        Utils::setProxyVars(true);
        $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https,http';
        $_SERVER['HTTP_X_FORWARDED_HOST'] = 'sp.example.com,proxy.internal';
        $_SERVER['HTTP_X_FORWARDED_PORT'] = '8443';
        $this->assertSame('https://sp.example.com:8443', Utils::getSelfURLhost());
    }

    /**
     * @covers OneLogin\Saml2\Utils::setBaseURLPath
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetBaseURLPath()
    {
        $this->assertNull(Utils::getBaseURLPath());

        Utils::setBaseURLPath('/');
        $this->assertEquals('/', Utils::getBaseURLPath());

        Utils::setBaseURLPath('sp');
        $this->assertEquals('/sp/', Utils::getBaseURLPath());

        Utils::setBaseURLPath('sp/');
        $this->assertEquals('/sp/', Utils::getBaseURLPath());

        Utils::setBaseURLPath('/sp');
        $this->assertEquals('/sp/', Utils::getBaseURLPath());

        Utils::setBaseURLPath('/sp/');
        $this->assertEquals('/sp/', Utils::getBaseURLPath());
    }

    /**
     * @covers OneLogin\Saml2\Utils::setBaseURLPath
     */
    public function testSetBaseURLPath2()
    {
        $_SERVER['HTTP_HOST'] = 'sp.example.com';
        $_SERVER['HTTPS'] = 'https';
        $_SERVER['REQUEST_URI'] = null;
        $_SERVER['QUERY_STRING'] = null;
        $_SERVER['SCRIPT_NAME'] = '/';
        unset($_SERVER['PATH_INFO']);

        Utils::setBaseURLPath('/');
        $this->assertEquals("https://sp.example.com/", Utils::getSelfURLNoQuery());
        $this->assertEquals("https://sp.example.com/", Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals("https://sp.example.com/", Utils::getSelfURL());
        $this->assertEquals('/', Utils::getBaseURLPath());
    }

    /**
     * @covers OneLogin\Saml2\Utils::setBaseURL
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetBaseURL()
    {
        $_SERVER['HTTP_HOST'] = 'sp.example.com';
        $_SERVER['HTTPS'] = 'https';
        $_SERVER['REQUEST_URI'] = '/example1/route.php?x=test';
        $_SERVER['QUERY_STRING'] = '?x=test';
        $_SERVER['SCRIPT_NAME'] = '/example1/route.php';
        unset($_SERVER['PATH_INFO']);

        $expectedUrlNQ = 'https://sp.example.com/example1/route.php';
        $expectedRoutedUrlNQ = 'https://sp.example.com/example1/route.php';
        $expectedUrl = 'https://sp.example.com/example1/route.php?x=test';

        Utils::setBaseURL("no-valid-url");
        $this->assertEquals('https', Utils::getSelfProtocol());
        $this->assertEquals('sp.example.com', Utils::getSelfHost());
        $this->assertNull(Utils::getSelfPort());
        $this->assertNull(Utils::getBaseURLPath());

        $this->assertEquals($expectedUrlNQ, Utils::getSelfURLNoQuery());
        $this->assertEquals($expectedRoutedUrlNQ, Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals($expectedUrl, Utils::getSelfURL());

        Utils::setBaseURL("http://anothersp.example.com:81/example2/");
        $expectedUrlNQ2 = 'http://anothersp.example.com:81/example2/example1/route.php';
        $expectedRoutedUrlNQ2 = 'http://anothersp.example.com:81/example2/example1/route.php';
        $expectedUrl2 = 'http://anothersp.example.com:81/example2/example1/route.php?x=test';

        $this->assertEquals('http', Utils::getSelfProtocol());
        $this->assertEquals('anothersp.example.com', Utils::getSelfHost());
        $this->assertSame(81, Utils::getSelfPort());
        $this->assertEquals('/example2/', Utils::getBaseURLPath());

        $this->assertEquals($expectedUrlNQ2, Utils::getSelfURLNoQuery());
        $this->assertEquals($expectedRoutedUrlNQ2, Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals($expectedUrl2, Utils::getSelfURL());

        $_SERVER['PATH_INFO'] = '/test';
        $expectedUrlNQ2 = 'http://anothersp.example.com:81/example2/example1/route.php/test';

        $this->assertEquals($expectedUrlNQ2, Utils::getSelfURLNoQuery());
        $this->assertEquals($expectedRoutedUrlNQ2, Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals($expectedUrl2, Utils::getSelfURL());
    }

    /**
     * The port of the base URL is an integer: the one that it has, or the default one of its protocol
     * (the default ports are not part of the URLs that are built)
     *
     * @covers OneLogin\Saml2\Utils::setBaseURL
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetBaseURLPort()
    {
        $cases = array(
            array('https://sp.example.com', 'https', 443, 'https://sp.example.com'),
            array('http://sp.example.com', 'http', 80, 'http://sp.example.com'),
            array('https://sp.example.com:443/path/', 'https', 443, 'https://sp.example.com'),
            array('http://sp.example.com:80/path/', 'http', 80, 'http://sp.example.com'),
            array('https://sp.example.com:8443/path/', 'https', 8443, 'https://sp.example.com:8443'),
            array('http://sp.example.com:8080', 'http', 8080, 'http://sp.example.com:8080'),
            // A port that is not valid is ignored, the default one of the protocol is used
            array('https://sp.example.com:abc/path/', 'https', 443, 'https://sp.example.com'),
            array('http://sp.example.com:/path/', 'http', 80, 'http://sp.example.com'),
            array('https://sp.example.com:99999/path/', 'https', 443, 'https://sp.example.com'),
        );
        foreach ($cases as $case) {
            list($baseURL, $protocol, $port, $expectedHost) = $case;
            Utils::setBaseURL($baseURL);
            $this->assertSame($protocol, Utils::getSelfProtocol(), $baseURL);
            $this->assertSame($port, Utils::getSelfPort(), $baseURL);
            $this->assertSame($expectedHost, Utils::getSelfURLhost(), $baseURL);
        }
    }

    /**
     * A bool true is not a base URL, so it is ignored: it does not clear the base URL that was set (the
     * URLs would be built again from the Host header of the request). The 'baseurl' setting is checked
     * only with empty(), so a true reaches setBaseURL. An empty value does clear it.
     *
     * @covers OneLogin\Saml2\Utils::setBaseURL
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSetBaseURLIgnoresATrue()
    {
        $_SERVER['HTTP_HOST'] = 'other.example.org';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        unset($_SERVER['PATH_INFO']);

        Utils::setBaseURL('https://sp.example.com:8443/app/');
        $this->assertSame('https://sp.example.com:8443', Utils::getSelfURLhost());
        $this->assertSame('/app/', Utils::getBaseURLPath());

        Utils::setBaseURL(true);
        $this->assertSame('https', Utils::getSelfProtocol());
        $this->assertSame('sp.example.com', Utils::getSelfHost());
        $this->assertSame(8443, Utils::getSelfPort());
        $this->assertSame('https://sp.example.com:8443', Utils::getSelfURLhost());
        $this->assertSame('/app/', Utils::getBaseURLPath());

        // Control: an empty value clears it, and the URL is built from the request
        Utils::setBaseURL(null);
        $this->assertSame('http://other.example.org', Utils::getSelfURLhost());
        $this->assertNull(Utils::getBaseURLPath());
    }

    /**
      * @covers OneLogin\Saml2\Utils::setBaseURL
      */
    public function testSetBaseURL2()
    {
        $_SERVER['HTTP_HOST'] = 'sp.example.com';
        $_SERVER['HTTPS'] = 'https';
        $_SERVER['REQUEST_URI'] = null;
        $_SERVER['QUERY_STRING'] = null;
        $_SERVER['SCRIPT_NAME'] = '/';
        unset($_SERVER['PATH_INFO']);

        Utils::setBaseURL('https://sp.example.com');
        $this->assertEquals("https://sp.example.com/", Utils::getSelfURLNoQuery());
        $this->assertEquals("https://sp.example.com/", Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals("https://sp.example.com/", Utils::getSelfURL());
        $this->assertEquals('/', Utils::getBaseURLPath());

        $_SERVER['REQUEST_URI'] = '/example1/path/route.php?x=test';
        $_SERVER['QUERY_STRING'] = '?x=test';
        $_SERVER['SCRIPT_NAME'] = '/example1/path/route.php';
        $this->assertEquals("https://sp.example.com/example1/path/route.php", Utils::getSelfURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route.php", Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route.php?x=test", Utils::getSelfURL());
        $this->assertEquals('/', Utils::getBaseURLPath());

        Utils::setBaseURLPath('/example1/path/');
        $this->assertEquals("https://sp.example.com/example1/path/route.php", Utils::getSelfURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route.php", Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route.php?x=test", Utils::getSelfURL());
        $this->assertEquals('/example1/path/', Utils::getBaseURLPath());

        $_SERVER['REQUEST_URI'] = '/example1/path/route/?x=test';
        $_SERVER['QUERY_STRING'] = '?x=test';
        $_SERVER['SCRIPT_NAME'] = '/example1/path/route';
        $this->assertEquals("https://sp.example.com/example1/path/route", Utils::getSelfURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route", Utils::getSelfRoutedURLNoQuery());
        $this->assertEquals("https://sp.example.com/example1/path/route/?x=test", Utils::getSelfURL());
        $this->assertEquals('/example1/path/', Utils::getBaseURLPath());

    }

    /**
     * Tests the getSelfURLhost method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getSelfURLhost
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfURLhost()
    {
        $hostname = Utils::getSelfHost();

        $this->assertEquals("http://$hostname", Utils::getSelfURLhost());

        $_SERVER['SERVER_PORT'] = '80';
        $this->assertEquals("http://$hostname", Utils::getSelfURLhost());

        $_SERVER['SERVER_PORT'] = '81';
        $this->assertEquals("http://$hostname:81", Utils::getSelfURLhost());

        $_SERVER['SERVER_PORT'] = '443';
        $this->assertEquals("https://$hostname", Utils::getSelfURLhost());

        unset($_SERVER['SERVER_PORT']);
        $_SERVER['HTTPS'] = 'on';
        $this->assertEquals("https://$hostname", Utils::getSelfURLhost());

        $_SERVER['SERVER_PORT'] = '444';
        $this->assertEquals("https://$hostname:444", Utils::getSelfURLhost());

        $_SERVER['SERVER_PORT'] = '443';
        $_SERVER['REQUEST_URI'] = '/onelogin';
        $this->assertEquals("https://$hostname", Utils::getSelfURLhost());

        $_SERVER['REQUEST_URI'] = 'https://$hostname/onelogin/sso';
        $this->assertEquals("https://$hostname", Utils::getSelfURLhost());
    }

    /**
     * Tests the getSelfURL method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getSelfURL
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfURL()
    {
        $url = Utils::getSelfURLhost();

        $this->assertEquals($url, Utils::getSelfURL());

        $_SERVER['REQUEST_URI'] = '/index.php';
        $this->assertEquals($url.'/index.php', Utils::getSelfURL());

        $_SERVER['REQUEST_URI'] = '/test/index.php?testing';
        $this->assertEquals($url.'/test/index.php?testing', Utils::getSelfURL());

        $_SERVER['REQUEST_URI'] = '/test/index.php?testing';
        $this->assertEquals($url.'/test/index.php?testing', Utils::getSelfURL());

        $_SERVER['REQUEST_URI'] = 'https://example.com/testing';
        $this->assertEquals($url.'/testing', Utils::getSelfURL());
    }

    /**
     * Tests the getSelfURLNoQuery method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getSelfURLNoQuery
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetSelfURLNoQuery()
    {
        $url = Utils::getSelfURLhost();
        $url .= $_SERVER['SCRIPT_NAME'];

        $this->assertEquals($url, Utils::getSelfURLNoQuery());

        $_SERVER['PATH_INFO'] = '/test';
        $this->assertEquals($url.'/test', Utils::getSelfURLNoQuery());
    }

    /**
     * Tests the getSelfRoutedURLNoQuery method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getSelfRoutedURLNoQuery
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function getSelfRoutedURLNoQuery()
    {
        $url = Utils::getSelfURLhost();
        $_SERVER['REQUEST_URI'] = 'example1/route?x=test';
        $_SERVER['QUERY_STRING'] = '?x=test';

        $url .= 'example1/route';

        $this->assertEquals($url, Utils::getSelfRoutedURLNoQuery());
    }

    /**
     * Builds a SAML message with only the root element.
     *
     * @param string      $name        The name of the root element
     * @param string|null $destination The Destination, null for no attribute
     *
     * @return DOMDocument
     */
    private function buildMessageWithDestination($name, $destination)
    {
        $attribute = isset($destination) ? ' Destination="' . $destination . '"' : '';
        $dom = new DOMDocument();
        $dom->loadXML('<samlp:' . $name . ' xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0"' . $attribute . '/>');

        return $dom;
    }

    /**
     * Calls checkDestination and returns the ValidationError thrown, if any.
     *
     * @return ValidationError|null
     */
    private function getDestinationError(DOMDocument $dom, array $security, $currentURL, $type)
    {
        try {
            Utils::checkDestination($dom, $security, $currentURL, $type);
        } catch (ValidationError $e) {
            return $e;
        }

        return null;
    }

    /**
     * The names of the messages whose Destination is checked.
     *
     * @return array
     */
    public function destinationMessageProvider()
    {
        return array(
            'Response' => array('Response', 'response'),
            'LogoutRequest' => array('LogoutRequest', 'LogoutRequest'),
            'LogoutResponse' => array('LogoutResponse', 'LogoutResponse'),
        );
    }

    /**
     * Tests the checkDestination method of the Utils
     * Case no Destination attribute
     *
     * @covers OneLogin\Saml2\Utils::checkDestination
     *
     * @dataProvider destinationMessageProvider
     */
    public function testCheckDestinationMissing($name, $type)
    {
        $currentURL = Utils::getSelfRoutedURLNoQuery();
        $dom = $this->buildMessageWithDestination($name, null);
        $security = array(
            'requireDestination' => false,
            'relaxDestinationValidation' => false,
            'destinationStrictlyMatches' => false,
        );

        $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));

        // The other settings do not make the attribute mandatory
        $security['destinationStrictlyMatches'] = true;
        $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));

        // Settings that are not defined are handled as false
        $this->assertNull($this->getDestinationError($dom, array(), $currentURL, $type));

        $security['requireDestination'] = true;
        $error = $this->getDestinationError($dom, $security, $currentURL, $type);
        $this->assertInstanceOf(ValidationError::class, $error);
        $this->assertEquals("The $type has no Destination value", $error->getMessage());
        $this->assertEquals(ValidationError::MISSING_DESTINATION, $error->getCode());

        // relaxDestinationValidation is about empty values, not about a missing attribute
        $security['relaxDestinationValidation'] = true;
        $error = $this->getDestinationError($dom, $security, $currentURL, $type);
        $this->assertInstanceOf(ValidationError::class, $error);
        $this->assertEquals(ValidationError::MISSING_DESTINATION, $error->getCode());
    }

    /**
     * Tests the checkDestination method of the Utils
     * Case empty Destination attribute
     *
     * @covers OneLogin\Saml2\Utils::checkDestination
     *
     * @dataProvider destinationMessageProvider
     */
    public function testCheckDestinationEmpty($name, $type)
    {
        $currentURL = Utils::getSelfRoutedURLNoQuery();
        $security = array(
            'requireDestination' => true,
            'relaxDestinationValidation' => false,
            'destinationStrictlyMatches' => true,
        );

        foreach (array('', ' ', "\n\t ") as $emptyValue) {
            $dom = $this->buildMessageWithDestination($name, $emptyValue);

            $security['relaxDestinationValidation'] = false;
            $error = $this->getDestinationError($dom, $security, $currentURL, $type);
            $this->assertInstanceOf(ValidationError::class, $error);
            $this->assertEquals("The $type has an empty Destination value", $error->getMessage());
            $this->assertEquals(ValidationError::EMPTY_DESTINATION, $error->getCode());

            $security['relaxDestinationValidation'] = true;
            $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));
        }
    }

    /**
     * Tests the checkDestination method of the Utils
     * Case Destination compared with the current URL
     *
     * @covers OneLogin\Saml2\Utils::checkDestination
     *
     * @dataProvider destinationMessageProvider
     */
    public function testCheckDestinationMatch($name, $type)
    {
        $currentURL = 'http://sp.example.com/saml/endpoint';
        $security = array(
            'requireDestination' => true,
            'relaxDestinationValidation' => false,
            'destinationStrictlyMatches' => false,
        );

        // Same URL, also with whitespaces around
        foreach (array($currentURL, '  ' . $currentURL . "\n") as $destination) {
            $dom = $this->buildMessageWithDestination($name, $destination);
            $security['destinationStrictlyMatches'] = false;
            $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));
            $security['destinationStrictlyMatches'] = true;
            $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));
        }

        // The Destination starts with the current URL: valid unless a strict match is required
        $dom = $this->buildMessageWithDestination($name, $currentURL . '/extra');
        $security['destinationStrictlyMatches'] = false;
        $this->assertNull($this->getDestinationError($dom, $security, $currentURL, $type));
        $security['destinationStrictlyMatches'] = true;
        $error = $this->getDestinationError($dom, $security, $currentURL, $type);
        $this->assertInstanceOf(ValidationError::class, $error);
        $this->assertEquals("The $type was received at $currentURL instead of $currentURL/extra", $error->getMessage());
        $this->assertEquals(ValidationError::WRONG_DESTINATION, $error->getCode());

        // Another URL
        $dom = $this->buildMessageWithDestination($name, 'http://other-sp.example.com/saml/endpoint');
        foreach (array(false, true) as $strictlyMatches) {
            $security['destinationStrictlyMatches'] = $strictlyMatches;
            // relaxDestinationValidation does not relax a wrong Destination
            foreach (array(false, true) as $relax) {
                $security['relaxDestinationValidation'] = $relax;
                $error = $this->getDestinationError($dom, $security, $currentURL, $type);
                $this->assertInstanceOf(ValidationError::class, $error);
                $this->assertEquals("The $type was received at $currentURL instead of http://other-sp.example.com/saml/endpoint", $error->getMessage());
                $this->assertEquals(ValidationError::WRONG_DESTINATION, $error->getCode());
            }
        }
    }

    /**
     * Tests the checkDestination method of the Utils
     * Case the Destination does not match the routed URL but matches the
     * URL of the request (baseurl with a routed path)
     *
     * @covers OneLogin\Saml2\Utils::checkDestination
     */
    public function testCheckDestinationNoRoutedURL()
    {
        $noRoutedURL = Utils::getSelfURLNoQuery();
        $routedURL = 'http://routed.example.com/other/path';
        $security = array(
            'requireDestination' => true,
            'relaxDestinationValidation' => false,
            'destinationStrictlyMatches' => true,
        );

        $dom = $this->buildMessageWithDestination('LogoutRequest', $noRoutedURL);
        $this->assertNull($this->getDestinationError($dom, $security, $routedURL, 'LogoutRequest'));

        $dom = $this->buildMessageWithDestination('LogoutRequest', $noRoutedURL . '/extra');
        $error = $this->getDestinationError($dom, $security, $routedURL, 'LogoutRequest');
        $this->assertInstanceOf(ValidationError::class, $error);
        $this->assertEquals(ValidationError::WRONG_DESTINATION, $error->getCode());

        $security['destinationStrictlyMatches'] = false;
        $this->assertNull($this->getDestinationError($dom, $security, $routedURL, 'LogoutRequest'));
    }

    /**
     * Gets the status of a message
     *
     * @covers OneLogin\Saml2\Utils::getStatus
     */
    public function testGetStatus()
    {
        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/response1.xml.base64'));
        $dom = new DOMDocument();
        $dom->loadXML($xml);

        $status = Utils::getStatus($dom);
        $this->assertEquals(Constants::STATUS_SUCCESS, $status['code']);

        $xml2 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/status_code_responder.xml.base64'));
        $dom2 = new DOMDocument();
        $dom2->loadXML($xml2);

        $status2 = Utils::getStatus($dom2);
        $this->assertEquals(Constants::STATUS_RESPONDER, $status2['code']);
        $this->assertEmpty($status2['msg']);

        $xml3 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/status_code_responer_and_msg.xml.base64'));
        $dom3 = new DOMDocument();
        $dom3->loadXML($xml3);

        $status3 = Utils::getStatus($dom3);
        $this->assertEquals(Constants::STATUS_RESPONDER, $status3['code']);
        $this->assertEquals('something_is_wrong', $status3['msg']);

        $xmlInv = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/no_status.xml.base64'));
        $domInv = new DOMDocument();
        $domInv->loadXML($xmlInv);

        try {
            $statusInv = Utils::getStatus($domInv);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertEquals('Missing Status on response', $e->getMessage());
        }

        $xmlInv2 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/no_status_code.xml.base64'));
        $domInv2 = new DOMDocument();
        $domInv2->loadXML($xmlInv2);

        try {
            $statusInv2 = Utils::getStatus($domInv2);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertEquals('Missing Status Code on response', $e->getMessage());
        }
    }

    /**
     * Tests the parseDuration method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::parseDuration
     */
    public function testParseDuration()
    {
        $duration = 'PT1393462294S';
        $timestamp = 1393876825;

        $parsedDuration = Utils::parseDuration($duration, $timestamp);
        $this->assertEquals(2787339119, $parsedDuration);

        $parsedDuration2 = Utils::parseDuration($duration);

        $this->assertTrue($parsedDuration2 > $parsedDuration);

        $invalidDuration = 'PT1Y';
        try {
            $parsedDuration3 = Utils::parseDuration($invalidDuration);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Invalid ISO 8601 duration', $e->getMessage());
        }

        $newDuration = 'P1Y1M';
        $parsedDuration4 = Utils::parseDuration($newDuration, $timestamp);
        $this->assertEquals(1428091225, $parsedDuration4);

        $negDuration = '-P14M';
        $parsedDuration5 = Utils::parseDuration($negDuration, $timestamp);
        $this->assertEquals(1357243225, $parsedDuration5);
    }

    /**
     * Tests the parseSAML2Time method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::parseSAML2Time
     */
    public function testParseSAML2Time()
    {
        $time = 1386650371;
        $SAMLTime = '2013-12-10T04:39:31Z';
        $this->assertEquals($time, Utils::parseSAML2Time($SAMLTime));

        try {
            Utils::parseSAML2Time('invalidSAMLTime');
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Invalid SAML2 timestamp passed', $e->getMessage());
        }

        // Now test if toolkit supports milliseconds
        $SAMLTime2 = '2013-12-10T04:39:31.120Z';
        $this->assertEquals($time, Utils::parseSAML2Time($SAMLTime2));
    }

    /**
     * Tests the parseTime2SAML method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::parseTime2SAML
     */
    public function testParseTime2SAML()
    {
        $time = 1386650371;
        $SAMLTime = '2013-12-10T04:39:31Z';
        $this->assertEquals($SAMLTime, Utils::parseTime2SAML($time));

        try {
            Utils::parseTime2SAML('invalidtime');
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Failed to parse time string', $e->getMessage());
        }
    }

    /**
     * Tests the getExpireTime method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::getExpireTime
     */
    public function testGetExpireTime()
    {
        $this->assertNull(Utils::getExpireTime());

        $this->assertNotNull(Utils::getExpireTime('PT1393462294S'));

        $this->assertEquals('1418186371', Utils::getExpireTime('PT1393462294S', '2014-12-10T04:39:31Z'));
        $this->assertEquals('1418186371', Utils::getExpireTime('PT1393462294S', 1418186371));

        $this->assertNotEquals('1418186371', Utils::getExpireTime('PT1393462294S', '2012-12-10T04:39:31Z'));
    }

    /**
     * Tests the query method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::query
     */
    public function testQuery()
    {
        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/valid_response.xml.base64'));
        $dom = new DOMDocument();
        $dom->loadXML($xml);

        $assertionNodes = Utils::query($dom, '/samlp:Response/saml:Assertion');
        $this->assertEquals(1, $assertionNodes->length);
        $assertion = $assertionNodes->item(0);
        $this->assertEquals('saml:Assertion', $assertion->tagName);

        $attributeStatementNodes = Utils::query($dom, '/samlp:Response/saml:Assertion/saml:AttributeStatement');
        $this->assertEquals(1, $attributeStatementNodes->length);
        $attributeStatement = $attributeStatementNodes->item(0);
        $this->assertEquals('saml:AttributeStatement', $attributeStatement->tagName);

        $attributeStatementNodes2 = Utils::query($dom, './saml:AttributeStatement', $assertion);
        $this->assertEquals(1, $attributeStatementNodes2->length);
        $attributeStatement2 = $attributeStatementNodes2->item(0);
        $this->assertEquals($attributeStatement, $attributeStatement2);

        $signatureResNodes = Utils::query($dom, '/samlp:Response/ds:Signature');
        $this->assertEquals(1, $signatureResNodes->length);
        $signatureRes = $signatureResNodes->item(0);
        $this->assertEquals('ds:Signature', $signatureRes->tagName);

        $signatureNodes = Utils::query($dom, '/samlp:Response/saml:Assertion/ds:Signature');
        $this->assertEquals(1, $signatureNodes->length);
        $signature = $signatureNodes->item(0);
        $this->assertEquals('ds:Signature', $signature->tagName);

        $signatureNodes2 = Utils::query($dom, './ds:Signature', $assertion);
        $this->assertEquals(1, $signatureNodes2->length);
        $signature2 = $signatureNodes2->item(0);
        $this->assertEquals($signature->textContent, $signature2->textContent);
        $this->assertNotEquals($signatureRes->textContent, $signature2->textContent);

        $signatureNodes3 = Utils::query($dom, './ds:SignatureValue', $assertion);
        $this->assertEquals(0, $signatureNodes3->length);

        $signatureNodes4 = Utils::query($dom, './ds:Signature/ds:SignatureValue', $assertion);
        $this->assertEquals(1, $signatureNodes4->length);

        $signatureNodes5 = Utils::query($dom, './/ds:SignatureValue', $assertion);
        $this->assertEquals(1, $signatureNodes5->length);
    }

    private function assertNameIdEncryptionAlgorithms($nameIdEnc, $dataAlgorithm)
    {
        $dom = new DOMDocument();
        $dom->loadXML('<root xmlns:saml="' . Constants::NS_SAML . '">' . $nameIdEnc . '</root>');
        $encryptedData = '/root/saml:EncryptedID/xenc:EncryptedData';
        $encryptedKey = $encryptedData . '/ds:KeyInfo/xenc:EncryptedKey';
        $this->assertSame($dataAlgorithm, Utils::query($dom, $encryptedData . '/xenc:EncryptionMethod/@Algorithm')->item(0)->nodeValue);
        $this->assertSame(XMLSecurityKey::RSA_OAEP_MGF1P, Utils::query($dom, $encryptedKey . '/xenc:EncryptionMethod/@Algorithm')->item(0)->nodeValue);
        // xmlseclibs 5 declares the digest of RSA-OAEP in the EncryptionMethod of the EncryptedKey
        $this->assertSame(XMLSecurityDSig::SHA1, Utils::query($dom, $encryptedKey . '/xenc:EncryptionMethod/ds:DigestMethod/@Algorithm')->item(0)->nodeValue);
    }

    /**
     * Tests the generateNameId method of the Utils
     * Adding a SPNameQualifier
     *
     * @covers OneLogin\Saml2\Utils::generateNameId
     */
    public function testGenerateNameIdWithSPNameQualifier()
    {
        $nameIdValue = 'ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde';
        $entityId = 'http://stuff.com/endpoints/metadata.php';
        $nameIDFormat = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

        $nameId = Utils::generateNameId(
            $nameIdValue,
            $entityId,
            $nameIDFormat
        );

        $expectedNameId = '<saml:NameID SPNameQualifier="http://stuff.com/endpoints/metadata.php" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde</saml:NameID>';

        $this->assertEquals($nameId, $expectedNameId);

        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $x509cert = $settingsInfo['idp']['x509cert'];
        $key = Utils::formatCert($x509cert);

        $nameIdEnc = Utils::generateNameId(
            $nameIdValue,
            $entityId,
            $nameIDFormat,
            $key
        );

        $this->assertNameIdEncryptionAlgorithms($nameIdEnc, XMLSecurityKey::AES128_CBC);

        // Check AES128_GCM support
        $nameIdEnc = Utils::generateNameId(
            $nameIdValue,
            $entityId,
            $nameIDFormat,
            $key,
            null,
            XMLSecurityKey::AES128_GCM
        );
        $this->assertNameIdEncryptionAlgorithms($nameIdEnc, XMLSecurityKey::AES128_GCM);
    }

    /**
     * Tests the generateNameId method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::generateNameId
     */
    public function testGenerateNameIdWithoutFormat()
    {
        $nameIdValue = 'ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde';
        $nameId = Utils::generateNameId(
            $nameIdValue,
            null,
            null
        );
        $expectedNameId = '<saml:NameID>ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde</saml:NameID>';
        $this->assertEquals($nameId, $expectedNameId);
    }

    /**
     * Tests the generateNameId method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::generateNameId
     */
    public function testGenerateNameIdWithoutSPNameQualifier()
    {
        //$xml = '<root xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'.$decrypted.'</root>';
        //$newDoc = new DOMDocument();

        $nameIdValue = 'ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde';
        $entityId = 'http://stuff.com/endpoints/metadata.php';
        $nameIDFormat = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';

        $nameId = Utils::generateNameId(
            $nameIdValue,
            null,
            $nameIDFormat
        );

        $expectedNameId = '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde</saml:NameID>';

        $this->assertEquals($nameId, $expectedNameId);

        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $x509cert = $settingsInfo['idp']['x509cert'];
        $key = Utils::formatCert($x509cert);

        $nameIdEnc = Utils::generateNameId(
            $nameIdValue,
            null,
            $nameIDFormat,
            $key
        );

        $this->assertNameIdEncryptionAlgorithms($nameIdEnc, XMLSecurityKey::AES128_CBC);
    }

    /**
     * Tests the deleteLocalSession method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::deleteLocalSession
     */
    public function testDeleteLocalSession()
    {
        if (getenv("TRAVIS")) {
            // Can't test that on TRAVIS
            $this->markTestSkipped("Can't test that on TRAVIS");
        } else {
            if (!isset($_SESSION)) {
                $_SESSION = array();
            }
            $_SESSION['samltest'] = true;

            $this->assertTrue(isset($_SESSION['samltest']));
            $this->assertTrue($_SESSION['samltest']);

            Utils::deleteLocalSession();
            $this->assertEmpty($_SESSION);
            $this->assertFalse(isset($_SESSION['samltest']));

            $prev = error_reporting(0);
            session_start();
            error_reporting($prev);

            $_SESSION['samltest'] = true;
            Utils::deleteLocalSession();
            $this->assertEmpty($_SESSION);
            $this->assertFalse(isset($_SESSION['samltest']));
        }
    }

    /**
     * Tests the isSessionStarted method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::isSessionStarted
     */
    public function testisSessionStarted()
    {
        if (getenv("TRAVIS")) {
            // Can't test that on TRAVIS
            $this->markTestSkipped("Can't test that on TRAVIS");
        } else {
            $this->assertFalse(Utils::isSessionStarted());

            $prev = error_reporting(0);
            session_start();
            error_reporting($prev);

            $this->assertTrue(Utils::isSessionStarted());
        }
    }


    /**
     * Tests the calculateX509Fingerprint method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::calculateX509Fingerprint
     */
    public function testCalculateX509Fingerprint()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $certPath = $settings->getCertPath();

        $key = file_get_contents($certPath.'sp.key');
        $cert = file_get_contents($certPath.'sp.crt');

        $this->assertNull(Utils::calculateX509Fingerprint($key));

        $this->assertNull(Utils::calculateX509Fingerprint(""));

        $this->assertNull(Utils::calculateX509Fingerprint($settingsInfo['idp']['x509cert']));

        $this->assertEquals('afe71c28ef740bc87425be13a2263d37971da1f9', Utils::calculateX509Fingerprint(Utils::formatCert($settingsInfo['idp']['x509cert'])));

        $this->assertEquals('afe71c28ef740bc87425be13a2263d37971da1f9', Utils::calculateX509Fingerprint($cert));

        $this->assertEquals('afe71c28ef740bc87425be13a2263d37971da1f9', Utils::calculateX509Fingerprint($cert, 'sha1'));

        $this->assertEquals('c51cfa06c7a49767f6eab18238eae1c56708e29264da3d11f538a12cd2c357ba', Utils::calculateX509Fingerprint($cert, 'sha256'));

        $this->assertEquals('bc5826e6f9429247254bae5e3c650e6968a36a62d23075eb168134978d88600559c10830c28711b2c29c7947c0c2eb1d', Utils::calculateX509Fingerprint($cert, 'sha384'));

        $this->assertEquals('3db29251b97559c67988ea0754cb0573fc409b6f75d89282d57cfb75089539b0bbdb2dcd9ec6e032549ecbc466439d5992e18db2cf5494ca2fe1b2e16f348dff', Utils::calculateX509Fingerprint($cert, 'sha512'));
    }

    /**
     * Tests the formatFingerPrint method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::formatFingerPrint
     */
    public function testFormatFingerPrint()
    {
        $fingerPrint1 = 'AF:E7:1C:28:EF:74:0B:C8:74:25:BE:13:A2:26:3D:37:97:1D:A1:F9';
        $this->assertEquals('afe71c28ef740bc87425be13a2263d37971da1f9', Utils::formatFingerPrint($fingerPrint1));

        $fingerPrint2 = 'afe71c28ef740bc87425be13a2263d37971da1f9';
        $this->assertEquals('afe71c28ef740bc87425be13a2263d37971da1f9', Utils::formatFingerPrint($fingerPrint2));
    }

    /**
     * Tests the decryptElement method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElement()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);

        $key = $settings->getSPkey();
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey($key);

        $xmlNameIdEnc = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/response_encrypted_nameid.xml.base64'));
        $domNameIdEnc = new DOMDocument();
        $domNameIdEnc->loadXML($xmlNameIdEnc);
        $encryptedNameIDNodes = $domNameIdEnc->getElementsByTagName('EncryptedID');
        $encryptedData = $encryptedNameIDNodes->item(0)->firstChild;
        $decryptedNameId = Utils::decryptElement($encryptedData, $seckey, allowRSA15KeyTransport: true);
        $this->assertEquals('saml:NameID', $decryptedNameId->tagName);
        $this->assertEquals('2de11defd199f8d5bb63f9b7deb265ba5c675c10', $decryptedNameId->nodeValue);

        $xmlAsssertionEnc = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/valid_encrypted_assertion.xml.base64'));
        $domAsssertionEnc = new DOMDocument();
        $domAsssertionEnc->loadXML($xmlAsssertionEnc);
        $encryptedAssertionEncNodes = $domAsssertionEnc->getElementsByTagName('EncryptedAssertion');
        $encryptedAssertionEncNode = $encryptedAssertionEncNodes->item(0);
        $encryptedDataAssertNodes = $encryptedAssertionEncNode->getElementsByTagName('EncryptedData');
        $encryptedDataAssert = $encryptedDataAssertNodes->item(0);
        $decryptedAssertion = Utils::decryptElement($encryptedDataAssert, $seckey, allowRSA15KeyTransport: true);

        $this->assertEquals('saml:Assertion', $decryptedAssertion->tagName);

        // The EncryptedID, not its EncryptedData: xmlseclibs 5 only reads the EncryptionMethod of the given node
        try {
            Utils::decryptElement($encryptedNameIDNodes->item(0), $seckey);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::KEY_ALGORITHM_ERROR, $e->getCode());
            $this->assertStringContainsString('Could not locate key algorithm in encrypted data', $e->getMessage());
        }

        $key2 = file_get_contents(TEST_ROOT . '/data/misc/sp2.key');
        $seckey2 = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey2->loadKey($key2);
        $decryptedNameId2 = Utils::decryptElement($encryptedData, $seckey2, allowRSA15KeyTransport: true);
        $this->assertEquals('saml:NameID', $decryptedNameId2->tagName);
        $this->assertEquals('2de11defd199f8d5bb63f9b7deb265ba5c675c10', $decryptedNameId2->nodeValue);

        $key3 = file_get_contents(TEST_ROOT . '/data/misc/sp2.key');
        $seckey3 = new XMLSecurityKey(XMLSecurityKey::RSA_SHA512, array('type' => 'private'));
        $seckey3->loadKey($key3);
        try {
            Utils::decryptElement($encryptedData, $seckey3, true, true);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertStringContainsString('Algorithm mismatch between input key and key used to encrypt  the symmetric key for the message', $e->getMessage());
        }

        $xmlNameIdEnc2 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/encrypted_nameID_without_EncMethod.xml.base64'));
        $domNameIdEnc2 = new DOMDocument();
        $domNameIdEnc2->loadXML($xmlNameIdEnc2);
        $encryptedNameIDNodes2 = $domNameIdEnc2->getElementsByTagName('EncryptedID');
        $encryptedData2 = $encryptedNameIDNodes2->item(0)->firstChild;
        try {
            Utils::decryptElement($encryptedData2, $seckey);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Unable to locate algorithm for this Encrypted Key', $e->getMessage());
        }

        $xmlNameIdEnc3 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/encrypted_nameID_without_keyinfo.xml.base64'));
        $domNameIdEnc3 = new DOMDocument();
        $domNameIdEnc3->loadXML($xmlNameIdEnc3);
        $encryptedNameIDNodes3 = $domNameIdEnc3->getElementsByTagName('EncryptedID');
        $encryptedData3 = $encryptedNameIDNodes3->item(0)->firstChild;
        try {
            Utils::decryptElement($encryptedData3, $seckey);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertStringContainsString('Algorithm mismatch between input key and key in message', $e->getMessage());
        }
    }

    /**
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementKeyTransport()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $key = $settings->getSPkey();
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey($key);

        $xmlOaep = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/response_encrypted_nameid_oaep.xml.base64'));
        $domOaep = new DOMDocument();
        $domOaep->loadXML($xmlOaep);
        $encryptedDataOaep = $domOaep->getElementsByTagName('EncryptedID')->item(0)->firstChild;
        $decryptedOaep = Utils::decryptElement($encryptedDataOaep, $seckey);
        $this->assertEquals('2de11defd199f8d5bb63f9b7deb265ba5c675c10', $decryptedOaep->nodeValue);

        $xmlRsa15 = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/response_encrypted_nameid.xml.base64'));
        $domRsa15 = new DOMDocument();
        $domRsa15->loadXML($xmlRsa15);
        $encryptedDataRsa15 = $domRsa15->getElementsByTagName('EncryptedID')->item(0)->firstChild;
        $decryptedRsa15 = Utils::decryptElement($encryptedDataRsa15, $seckey, true, true);
        $this->assertEquals('2de11defd199f8d5bb63f9b7deb265ba5c675c10', $decryptedRsa15->nodeValue);

        try {
            Utils::decryptElement($encryptedDataRsa15, $seckey);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('RSA-1.5 key transport is disabled', $e->getMessage());
        }
    }

    /**
     * A decrypted session key of unexpected size must fail as a regular decryption error
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementUnexpectedKeySize()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        foreach (array(5, 24, 32) as $size) {
            $dom = new DOMDocument();
            $dom->loadXML($this->buildEncryptedNameId(XMLSecurityKey::RSA_OAEP_MGF1P, random_bytes($size)));
            try {
                Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('Failure decrypting Data', $e->getMessage());
            }
        }
    }

    /**
     * With RSA-1.5 enabled, an invalid key transport must be indistinguishable from a valid one
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementRSA15NoOracle()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        $encryptedIds = array(
            'garbage' => $this->buildEncryptedNameId(XMLSecurityKey::RSA_1_5, null, true),
            'wrongKey' => $this->buildEncryptedNameId(XMLSecurityKey::RSA_1_5, random_bytes(16)),
            'wrongSize' => $this->buildEncryptedNameId(XMLSecurityKey::RSA_1_5, random_bytes(5)),
        );
        foreach ($encryptedIds as $encryptedId) {
            $dom = new DOMDocument();
            $dom->loadXML($encryptedId);
            try {
                Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey, true, true);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('Failure decrypting Data', $e->getMessage());
            }
        }

        $dom = new DOMDocument();
        $dom->loadXML($this->buildEncryptedNameId(XMLSecurityKey::RSA_1_5));
        $decrypted = Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey, true, true);
        $this->assertEquals('ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69', $decrypted->nodeValue);
    }

    /**
     * @covers OneLogin\Saml2\Utils::decryptElement
     * @covers OneLogin\Saml2\Utils::createDecryptionContext
     */
    public function testDecryptElementAllowCBCEncryption()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        // aes128-cbc + rsa-oaep-mgf1p
        $dom = new DOMDocument();
        $dom->loadXML(base64_decode(file_get_contents(TEST_ROOT . '/data/responses/response_encrypted_nameid_oaep.xml.base64')));
        $encryptedData = $dom->getElementsByTagName('EncryptedData')->item(0);

        $decrypted = Utils::decryptElement($encryptedData, $seckey);
        $this->assertEquals('2de11defd199f8d5bb63f9b7deb265ba5c675c10', $decrypted->nodeValue);

        try {
            Utils::decryptElement($encryptedData, $seckey, true, false, false);
            $this->fail('Exception was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::ENCRYPTION_ALGORITHM_NOT_ALLOWED, $e->getCode());
            $this->assertEquals(
                "Data encryption algorithm is not allowed: '" . XMLSecurityKey::AES128_CBC . "'. Enable the allowCBCEncryption security setting to accept it",
                $e->getMessage()
            );
        }

        // AES-GCM is still accepted
        $dom = new DOMDocument();
        $dom->loadXML($this->buildEncryptedNameId());
        $decrypted = Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey, true, false, false);
        $this->assertEquals('ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69', $decrypted->nodeValue);
    }

    /**
     * Every failure that depends on the decrypted bytes is reported the same way,
     * so a CBC padding error can not be told apart from a parsing error
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementFailuresAreUniform()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        $nameId = '<saml:NameID xmlns:saml="' . Constants::NS_SAML . '">ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69</saml:NameID>';
        $encryptedData = $this->encryptForSP($nameId, XMLSecurityKey::RSA_OAEP_MGF1P, null, false, XMLSecurityKey::AES128_CBC);

        $failures = 0;
        $outcomes = array();
        for ($value = 0; $value < 256; $value++) {
            $dom = new DOMDocument();
            $dom->loadXML($encryptedData);
            $xpath = new DOMXPath($dom);
            $xpath->registerNamespace('xenc', Constants::NS_XENC);
            $cipherValue = $xpath->query('/xenc:EncryptedData/xenc:CipherData/xenc:CipherValue')->item(0);

            // The last byte of the second to last block changes the padding byte of the
            // plaintext (and garbles the previous block): invalid padding for most values,
            // valid padding but invalid XML for 1 to 16
            $raw = base64_decode($cipherValue->nodeValue);
            $raw[strlen($raw) - 17] = chr($value);
            $cipherValue->nodeValue = base64_encode($raw);

            try {
                Utils::decryptElement($dom->documentElement, $seckey);
            } catch (ValidationError $e) {
                $failures++;
                $outcomes[$e->getCode() . ': ' . $e->getMessage()] = true;
            }
        }

        $this->assertGreaterThan(240, $failures);
        $this->assertSame(array(ValidationError::DECRYPTION_FAILED . ': Failure decrypting Data'), array_keys($outcomes));
    }

    /**
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementRSAOAEP()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        $dom = new DOMDocument();
        $dom->loadXML($this->buildEncryptedNameId(XMLSecurityKey::RSA_OAEP));
        $decrypted = Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey);
        $this->assertEquals('ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69', $decrypted->nodeValue);
    }

    /**
     * The RSA-OAEP parameters declared in the EncryptionMethod of the EncryptedKey are used
     * (xmlseclibs 4 ignored them), and the ones that XML Encryption defines as default
     * (SHA-1 digest, MGF1 with SHA-1) when they are not declared
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementRSAOAEPParameters()
    {
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        $nameIdValue = 'ONELOGIN_9c86c4542ab9d6fce07f2f7fd335287b9b3cdf69';
        $nameId = '<saml:NameID xmlns:saml="' . Constants::NS_SAML . '">' . $nameIdValue . '</saml:NameID>';
        $mgf1sha1 = 'http://www.w3.org/2009/xmlenc11#mgf1sha1';
        $mgf1sha256 = 'http://www.w3.org/2009/xmlenc11#mgf1sha256';

        $declared = array(
            'rsa-oaep-mgf1p, SHA-256 digest' => array(XMLSecurityKey::RSA_OAEP_MGF1P, array(XMLSecurityDSig::SHA256)),
            'rsa-oaep, SHA-1 digest and MGF1 with SHA-1' => array(XMLSecurityKey::RSA_OAEP, array(XMLSecurityDSig::SHA1, $mgf1sha1)),
            'rsa-oaep, SHA-256 digest and MGF1 with SHA-1' => array(XMLSecurityKey::RSA_OAEP, array(XMLSecurityDSig::SHA256, $mgf1sha1)),
            'rsa-oaep, SHA-256 digest and MGF1 with SHA-256' => array(XMLSecurityKey::RSA_OAEP, array(XMLSecurityDSig::SHA256, $mgf1sha256)),
        );
        foreach ($declared as $name => list($keyTransport, $oaepParameters)) {
            $encryptedData = $this->encryptForSP($nameId, $keyTransport, null, false, XMLSecurityKey::AES128_GCM, $oaepParameters);
            $this->assertStringContainsString('Algorithm="' . $oaepParameters[0] . '"', $encryptedData, $name);

            $dom = new DOMDocument();
            $dom->loadXML($encryptedData);
            $decrypted = Utils::decryptElement($dom->documentElement, $seckey);
            $this->assertEquals($nameIdValue, $decrypted->nodeValue, $name);
        }

        $withoutParameters = function ($encryptedData) {
            $dom = new DOMDocument();
            $dom->loadXML($encryptedData);
            $encryptedKey = $dom->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptedKey')->item(0);
            $encryptionMethod = $encryptedKey->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptionMethod')->item(0);
            while ($encryptionMethod->firstChild) {
                $encryptionMethod->removeChild($encryptionMethod->firstChild);
            }
            return $dom;
        };

        // rsa-oaep with no parameters declared: the default ones
        $dom = $withoutParameters($this->encryptForSP($nameId, XMLSecurityKey::RSA_OAEP, null, false, XMLSecurityKey::AES128_GCM, array(XMLSecurityDSig::SHA1, $mgf1sha1)));
        $decrypted = Utils::decryptElement($dom->documentElement, $seckey);
        $this->assertEquals($nameIdValue, $decrypted->nodeValue);

        // xmlseclibs 4 encrypted rsa-oaep with SHA-256 and did not declare it: that key can not be decrypted
        $dom = $withoutParameters($this->encryptForSP($nameId, XMLSecurityKey::RSA_OAEP, null, false, XMLSecurityKey::AES128_GCM, array(XMLSecurityDSig::SHA256, $mgf1sha256)));
        try {
            Utils::decryptElement($dom->documentElement, $seckey);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::DECRYPTION_FAILED, $e->getCode());
        }

        // Parameters that are not valid are rejected (xmlseclibs 4 did not read them)
        $notValid = array(
            'element that is not a parameter' => '<foo:Bar xmlns:foo="urn:example:foo"/>',
            'second DigestMethod' => '<dsig:DigestMethod xmlns:dsig="' . Constants::NS_DS . '" Algorithm="' . XMLSecurityDSig::SHA1 . '"/>',
            'digest that is not supported' => '<dsig:DigestMethod xmlns:dsig="' . Constants::NS_DS . '" Algorithm="http://www.w3.org/2001/04/xmldsig-more#md5"/>',
            'OAEPparams that is not Base64' => '<xenc:OAEPparams xmlns:xenc="' . Constants::NS_XENC . '">!</xenc:OAEPparams>',
            'KeySize that is not the one of the key of the SP' => '<xenc:KeySize xmlns:xenc="' . Constants::NS_XENC . '">2048</xenc:KeySize>',
        );
        foreach ($notValid as $name => $parameter) {
            $dom = $withoutParameters($this->encryptForSP($nameId));
            if ($name === 'second DigestMethod') {
                $parameter .= $parameter;
            }
            $fragment = $dom->createDocumentFragment();
            $fragment->appendXML($parameter);
            $encryptedKey = $dom->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptedKey')->item(0);
            $encryptedKey->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptionMethod')->item(0)->appendChild($fragment);

            try {
                Utils::decryptElement($dom->documentElement, $seckey);
                $this->fail('Exception was not raised: ' . $name);
            } catch (Exception $e) {
                $this->assertNotSame('', $e->getMessage(), $name);
            }
        }
    }

    /**
     * An EncryptedData that is encrypted directly with the RSA key of the SP using RSA-1.5 (it has
     * no EncryptedKey) is not decrypted, also when the RSA-1.5 key transport is allowed. With RSA-OAEP
     * it is decrypted, if the key that the method receives is a key of that algorithm
     *
     * @covers OneLogin\Saml2\Utils::decryptElement
     */
    public function testDecryptElementEncryptedDirectlyWithRSA()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $pem = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key');

        $encryptDirectly = function ($algorithm) use ($cert) {
            $doc = new DOMDocument();
            $doc->loadXML('<saml:NameID xmlns:saml="' . Constants::NS_SAML . '">a@b.com</saml:NameID>');
            $enc = new XMLSecEnc();
            // xmlseclibs 5 needs it to encrypt directly with RSA-1.5
            $enc->allowRSA15KeyTransport = true;
            $enc->setNode($doc->documentElement);
            $enc->type = XMLSecEnc::Element;
            $publicKey = new XMLSecurityKey($algorithm, array('type' => 'public'));
            $publicKey->loadKey($cert, false, true);
            $encryptedData = $enc->encryptNode($publicKey, false);
            $this->assertSame(0, $encryptedData->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptedKey')->length);
            $this->assertSame($algorithm, $encryptedData->getElementsByTagNameNS(Constants::NS_XENC, 'EncryptionMethod')->item(0)->getAttribute('Algorithm'));

            return $encryptedData;
        };

        $rsa15Key = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $rsa15Key->loadKey($pem);

        $encryptedData = $encryptDirectly(XMLSecurityKey::RSA_1_5);
        try {
            Utils::decryptElement($encryptedData, $rsa15Key);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::ENCRYPTION_ALGORITHM_NOT_ALLOWED, $e->getCode());
        }
        try {
            Utils::decryptElement($encryptedData, $rsa15Key, true, true);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::DECRYPTION_FAILED, $e->getCode());
        }

        $encryptedData = $encryptDirectly(XMLSecurityKey::RSA_OAEP_MGF1P);
        try {
            Utils::decryptElement($encryptedData, $rsa15Key);
            $this->fail('ValidationError was not raised');
        } catch (ValidationError $e) {
            $this->assertSame(ValidationError::KEY_ALGORITHM_ERROR, $e->getCode());
        }
        $oaepKey = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, array('type' => 'private'));
        $oaepKey->loadKey($pem);
        $this->assertEquals('a@b.com', Utils::decryptElement($encryptedData, $oaepKey)->nodeValue);
    }

    /**
     * xmlseclibs 5 only accepts RSA-OAEP key transport and AES-GCM data encryption by default:
     * the decryption context accepts what the allowRSA15KeyTransport and allowCBCEncryption
     * settings allow
     *
     * @covers OneLogin\Saml2\Utils::createDecryptionContext
     */
    public function testCreateDecryptionContext()
    {
        $oaep = array(XMLSecurityKey::RSA_OAEP_MGF1P, XMLSecurityKey::RSA_OAEP);
        $gcm = array(XMLSecurityKey::AES128_GCM, XMLSecurityKey::AES192_GCM, XMLSecurityKey::AES256_GCM);
        $cbc = array(XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES192_CBC, XMLSecurityKey::AES256_CBC, XMLSecurityKey::TRIPLEDES_CBC);

        $enc = Utils::createDecryptionContext();
        $this->assertFalse($enc->allowRSA15KeyTransport);
        $this->assertEqualsCanonicalizing($oaep, $enc->allowedKeyAlgorithms);
        $this->assertEqualsCanonicalizing(array_merge($gcm, $cbc), $enc->allowedDataAlgorithms);

        $enc = Utils::createDecryptionContext(true, false);
        $this->assertTrue($enc->allowRSA15KeyTransport);
        $this->assertEqualsCanonicalizing(array_merge($oaep, array(XMLSecurityKey::RSA_1_5)), $enc->allowedKeyAlgorithms);
        $this->assertEqualsCanonicalizing($gcm, $enc->allowedDataAlgorithms);

        $enc = Utils::createDecryptionContext(false, false);
        $this->assertFalse($enc->allowRSA15KeyTransport);
        $this->assertEqualsCanonicalizing($oaep, $enc->allowedKeyAlgorithms);
        $this->assertEqualsCanonicalizing($gcm, $enc->allowedDataAlgorithms);

        $enc = Utils::createDecryptionContext(true, true);
        $this->assertTrue($enc->allowRSA15KeyTransport);
        $this->assertEqualsCanonicalizing(array_merge($oaep, array(XMLSecurityKey::RSA_1_5)), $enc->allowedKeyAlgorithms);
        $this->assertEqualsCanonicalizing(array_merge($gcm, $cbc), $enc->allowedDataAlgorithms);
    }

    /**
     * An encrypted NameID generated by the toolkit can be decrypted with the default settings
     *
     * @covers OneLogin\Saml2\Utils::generateNameId
     */
    public function testGenerateNameIdEncryptedRoundTrip()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $seckey = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
        $seckey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        foreach (array(XMLSecurityKey::AES128_CBC, XMLSecurityKey::AES128_GCM) as $encAlg) {
            $nameIdEnc = Utils::generateNameId('ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde', null, null, $cert, null, $encAlg);
            $this->assertStringNotContainsString(XMLSecurityKey::RSA_1_5, $nameIdEnc);

            $dom = new DOMDocument();
            $dom->loadXML('<root xmlns:saml="' . Constants::NS_SAML . '">' . $nameIdEnc . '</root>');
            $decrypted = Utils::decryptElement($dom->getElementsByTagName('EncryptedData')->item(0), $seckey);
            $this->assertEquals('ONELOGIN_ce998811003f4e60f8b07a311dc641621379cfde', $decrypted->nodeValue);
        }
    }

    /**
     * @covers OneLogin\Saml2\Utils::castKey
     */
    public function testCastKey()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, array('type' => 'public'));
        $key->loadKey($cert, false, true);

        $this->assertSame($key, Utils::castKey($key, XMLSecurityKey::RSA_SHA1));

        $newKey = Utils::castKey($key, XMLSecurityKey::RSA_SHA256);
        $this->assertEquals(XMLSecurityKey::RSA_SHA256, $newKey->type);
        $this->assertEquals($key->getX509Certificate(), $newKey->getX509Certificate());

        $privateKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'private'));
        $privateKey->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));
        $this->assertEquals(1, $newKey->verifySignature('data', $privateKey->signData('data')));

        try {
            Utils::castKey($key, XMLSecurityKey::HMAC_SHA1);
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertEquals('Unsupported signing algorithm.', $e->getMessage());
        }
    }

    /**
     * @covers OneLogin\Saml2\Utils::validateBinarySign
     */
    public function testValidateBinarySignAlgorithms()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $idpData = array('x509cert' => $cert);
        // First cert does not match the signing key
        $idpDataMulti = array('x509certMulti' => array('signing' => array(
            Utils::formatCert($settingsInfo['idp']['x509cert']),
            $cert
        )));

        $samlRequest = base64_encode(gzdeflate('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="ONELOGIN_21584ccdfaca36a145ae990442dcd96bfe60151e" Version="2.0" IssueInstant="2014-03-31T18:23:24Z"/>'));
        $relayState = 'http://relay.example.com/';

        foreach (array(XMLSecurityKey::RSA_SHA1, XMLSecurityKey::RSA_SHA256, XMLSecurityKey::RSA_SHA384, XMLSecurityKey::RSA_SHA512) as $signAlg) {
            $key = new XMLSecurityKey($signAlg, array('type' => 'private'));
            $key->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));
            $msg = 'SAMLRequest='.urlencode($samlRequest).'&RelayState='.urlencode($relayState).'&SigAlg='.urlencode($signAlg);
            $getData = array(
                'SAMLRequest' => $samlRequest,
                'RelayState' => $relayState,
                'SigAlg' => $signAlg,
                'Signature' => base64_encode($key->signData($msg))
            );

            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, $idpData));
            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, $idpDataMulti));

            $getData['RelayState'] = 'http://evil.example.com/';
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, $idpData));
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, $idpDataMulti));
        }
    }

    public function testRejectsKeyTransportAsRedirectSignatureAlgorithm()
    {
        $idpData = array('x509cert' => file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt'));
        $getData = array(
            'SAMLRequest' => 'request',
            'SigAlg' => XMLSecurityKey::RSA_1_5,
            'Signature' => base64_encode('invalid')
        );

        $this->expectException(ValidationError::class);
        $this->expectExceptionCode(ValidationError::INVALID_SIGNATURE);
        Utils::validateBinarySign('SAMLRequest', $getData, $idpData);
    }

    /**
     * A certificate that can not verify the signature (its key is not an RSA one) is not a
     * valid one, and the rest of the certificates are still tried. xmlseclibs 5 throws an
     * Exception for such a key, where xmlseclibs 4 returned -1. For the certificate of
     * another RSA key it returns 0
     *
     * @covers OneLogin\Saml2\Utils::validateBinarySign
     */
    public function testValidateBinarySignWithCertOfOtherKeyType()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $ecCert = file_get_contents(TEST_ROOT . '/data/misc/ec.crt');
        $otherCert = file_get_contents(TEST_ROOT . '/data/misc/rsa2.crt');

        $samlRequest = base64_encode(gzdeflate('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="ONELOGIN_21584ccdfaca36a145ae990442dcd96bfe60151e" Version="2.0" IssueInstant="2014-03-31T18:23:24Z"/>'));

        foreach (array(XMLSecurityKey::RSA_SHA1, XMLSecurityKey::RSA_SHA256) as $signAlg) {
            $key = new XMLSecurityKey($signAlg, array('type' => 'private'));
            $key->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));
            $getData = array(
                'SAMLRequest' => $samlRequest,
                'SigAlg' => $signAlg,
                'Signature' => base64_encode($key->signData('SAMLRequest='.urlencode($samlRequest).'&SigAlg='.urlencode($signAlg)))
            );

            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509cert' => $cert)));
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509cert' => $ecCert)));
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($ecCert)))));
            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($ecCert, $cert)))));
            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($cert, $ecCert)))));

            // The certificate of another RSA key: the signature does not match (no Exception)
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509cert' => $otherCert)));
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($otherCert, $ecCert)))));
            $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($otherCert, $ecCert, $cert)))));
        }
    }

    /**
     * A certificate of the IdP that xmlseclibs can not load does not stop the validation: the
     * rest of the certificates are still tried, and the Exception of xmlseclibs is thrown only
     * when none of them verifies the signature. xmlseclibs 5.0.3 does not load a certificate
     * whose RSA key has more than 16384 bits
     *
     * @covers OneLogin\Saml2\Utils::validateBinarySign
     */
    public function testValidateBinarySignWithCertThatCanNotBeLoaded()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $otherCert = file_get_contents(TEST_ROOT . '/data/misc/rsa2.crt');
        $bigCert = file_get_contents(TEST_ROOT . '/data/misc/rsa16392.crt');
        $notACert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

        $samlRequest = base64_encode(gzdeflate('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="ONELOGIN_21584ccdfaca36a145ae990442dcd96bfe60151e" Version="2.0" IssueInstant="2014-03-31T18:23:24Z"/>'));

        foreach (array(XMLSecurityKey::RSA_SHA1, XMLSecurityKey::RSA_SHA256) as $signAlg) {
            $key = new XMLSecurityKey($signAlg, array('type' => 'private'));
            $key->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));
            $getData = array(
                'SAMLRequest' => $samlRequest,
                'SigAlg' => $signAlg,
                'Signature' => base64_encode($key->signData('SAMLRequest='.urlencode($samlRequest).'&SigAlg='.urlencode($signAlg)))
            );

            foreach (array($bigCert, $notACert) as $badCert) {
                $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($badCert, $cert)))));
                $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($cert, $badCert)))));
                $this->assertTrue(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($otherCert, $badCert, $cert)))));

                $notValid = array(
                    array('x509cert' => $badCert),
                    array('x509certMulti' => array('signing' => array($badCert))),
                    array('x509certMulti' => array('signing' => array($badCert, $otherCert))),
                    array('x509certMulti' => array('signing' => array($otherCert, $badCert)))
                );
                foreach ($notValid as $idpData) {
                    try {
                        Utils::validateBinarySign('SAMLRequest', $getData, $idpData);
                        $this->fail('Exception was not raised');
                    } catch (Exception $e) {
                        $this->assertEquals('Unable to extract certificate', $e->getMessage());
                    }
                }
            }
        }
    }

    /**
     * A SigAlg that is not a supported signature algorithm, with one and with several
     * certificates of the IdP
     *
     * @covers OneLogin\Saml2\Utils::validateBinarySign
     */
    public function testValidateBinarySignUnsupportedSigAlg()
    {
        $cert = file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.crt');
        $otherCert = file_get_contents(TEST_ROOT . '/data/misc/rsa2.crt');
        $samlRequest = base64_encode(gzdeflate('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="ONELOGIN_21584ccdfaca36a145ae990442dcd96bfe60151e" Version="2.0" IssueInstant="2014-03-31T18:23:24Z"/>'));

        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, array('type' => 'private'));
        $key->loadKey(file_get_contents(TEST_ROOT . '/data/customPath/certs/sp.key'));

        foreach (array(XMLSecurityKey::RSA_1_5, XMLSecurityKey::HMAC_SHA1, XMLSecurityKey::ECDSA_SHA256, 'urn:example:unknown') as $signAlg) {
            $getData = array(
                'SAMLRequest' => $samlRequest,
                'SigAlg' => $signAlg,
                'Signature' => base64_encode($key->signData('SAMLRequest='.urlencode($samlRequest).'&SigAlg='.urlencode($signAlg)))
            );

            try {
                Utils::validateBinarySign('SAMLRequest', $getData, array('x509cert' => $cert));
                $this->fail('ValidationError was not raised: ' . $signAlg);
            } catch (ValidationError $e) {
                $this->assertSame(ValidationError::INVALID_SIGNATURE, $e->getCode(), $signAlg);
            }

            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($cert, $cert)))), $signAlg);
            $this->assertFalse(Utils::validateBinarySign('SAMLRequest', $getData, array('x509certMulti' => array('signing' => array($otherCert, $cert)))), $signAlg);
        }
    }

    /**
     * RSA-1.5 and RSA-OAEP are key transport algorithms: xmlseclibs 5 does not sign with them
     *
     * @covers OneLogin\Saml2\Utils::addSign
     */
    public function testAddSignKeyTransportAlgorithm()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $xmlAuthn = base64_decode(file_get_contents(TEST_ROOT . '/data/requests/authn_request.xml.base64'));

        foreach (array(XMLSecurityKey::RSA_1_5, XMLSecurityKey::RSA_OAEP_MGF1P, XMLSecurityKey::RSA_OAEP) as $algorithm) {
            try {
                Utils::addSign($xmlAuthn, $settings->getSPkey(), $settings->getSPcert(), $algorithm);
                $this->fail('Exception was not raised: ' . $algorithm);
            } catch (Exception $e) {
                $this->assertStringContainsString($algorithm, $e->getMessage());
            }
        }
    }

    /**
     * Tests the addSign method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::addSign
     */
    public function testAddSign()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $key = $settings->getSPkey();
        $cert = $settings->getSPcert();

        $xmlAuthn = base64_decode(file_get_contents(TEST_ROOT . '/data/requests/authn_request.xml.base64'));
        $xmlAuthnSigned = Utils::addSign($xmlAuthn, $key, $cert);
        $this->assertStringContainsString('<ds:SignatureValue>', $xmlAuthnSigned);
        $this->assertStringContainsString('<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>', $xmlAuthnSigned);
        $this->assertStringContainsString('<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>', $xmlAuthnSigned);
        $res = new DOMDocument();
        $res->loadXML($xmlAuthnSigned);
        $dsSignature = $res->firstChild->firstChild->nextSibling->nextSibling;
        $this->assertStringContainsString('ds:Signature', $dsSignature->tagName);

        $dom = new DOMDocument();
        $dom->loadXML($xmlAuthn);
        $xmlAuthnSigned2 = Utils::addSign($dom, $key, $cert, XMLSecurityKey::RSA_SHA384, XMLSecurityDSig::SHA512);
        $this->assertStringContainsString('<ds:SignatureValue>', $xmlAuthnSigned2);
        $this->assertStringContainsString('<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"/>', $xmlAuthnSigned2);
        $this->assertStringContainsString('<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>', $xmlAuthnSigned2);
        $this->assertTrue(Utils::validateSign($xmlAuthnSigned2, $cert));
        $res2 = new DOMDocument();
        $res2->loadXML($xmlAuthnSigned2);
        $dsSignature2 = $res2->firstChild->firstChild->nextSibling->nextSibling;
        $this->assertStringContainsString('ds:Signature', $dsSignature2->tagName);

        $xmlLogoutReq = base64_decode(file_get_contents(TEST_ROOT . '/data/logout_requests/logout_request.xml.base64'));
        $xmlLogoutReqSigned = Utils::addSign($xmlLogoutReq, $key, $cert, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA512);
        $this->assertStringContainsString('<ds:SignatureValue>', $xmlLogoutReqSigned);
        $this->assertStringContainsString('<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>', $xmlLogoutReqSigned);
        $this->assertStringContainsString('<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>', $xmlLogoutReqSigned);
        $res3 = new DOMDocument();
        $res3->loadXML($xmlLogoutReqSigned);
        $dsSignature3 = $res3->firstChild->firstChild->nextSibling->nextSibling;
        $this->assertStringContainsString('ds:Signature', $dsSignature3->tagName);

        $xmlLogoutRes = base64_decode(file_get_contents(TEST_ROOT . '/data/logout_responses/logout_response.xml.base64'));
        $xmlLogoutResSigned = Utils::addSign($xmlLogoutRes, $key, $cert, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA512);
        $this->assertStringContainsString('<ds:SignatureValue>', $xmlLogoutResSigned);
        $this->assertStringContainsString('<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>', $xmlLogoutResSigned);
        $this->assertStringContainsString('<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>', $xmlLogoutResSigned);
        $res4 = new DOMDocument();
        $res4->loadXML($xmlLogoutResSigned);
        $dsSignature4 = $res4->firstChild->firstChild->nextSibling->nextSibling;
        $this->assertStringContainsString('ds:Signature', $dsSignature4->tagName);

        $xmlMetadata = file_get_contents(TEST_ROOT . '/data/metadata/metadata_settings1.xml');
        $xmlMetadataSigned = Utils::addSign($xmlMetadata, $key, $cert, XMLSecurityKey::RSA_SHA256, XMLSecurityDSig::SHA512);
        $this->assertStringContainsString('<ds:SignatureValue>', $xmlMetadataSigned);
        $this->assertStringContainsString('<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>', $xmlMetadataSigned);
        $this->assertStringContainsString('<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>', $xmlMetadataSigned);
        $res5 = new DOMDocument();
        $res5->loadXML($xmlMetadataSigned);
        $dsSignature5 = $res5->firstChild->firstChild;
        $this->assertStringContainsString('ds:Signature', $dsSignature5->tagName);
    }

    /**
     * Tests the validateSign method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSign()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();
        $cert = $idpData['x509cert'];
        $fingerprint = Utils::calculateX509Fingerprint($cert);
        $fingerprint256 = Utils::calculateX509Fingerprint($cert, 'sha256');

        $xmlMetadataSigned = file_get_contents(TEST_ROOT . '/data/metadata/signed_metadata_settings1.xml');
        $this->assertTrue(Utils::validateSign($xmlMetadataSigned, $cert));
        $this->assertTrue(Utils::validateSign($xmlMetadataSigned, null, $fingerprint));
        $this->assertTrue(Utils::validateSign($xmlMetadataSigned, null, $fingerprint, 'sha1'));
        $this->assertFalse(Utils::validateSign($xmlMetadataSigned, null, $fingerprint, 'sha256'));
        $this->assertTrue(Utils::validateSign($xmlMetadataSigned, null, $fingerprint256, 'sha256'));

        $xmlResponseMsgSigned = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_message_response.xml.base64'));
        $this->assertTrue(Utils::validateSign($xmlResponseMsgSigned, $cert));
        $this->assertTrue(Utils::validateSign($xmlResponseMsgSigned, null, $fingerprint));

        $xmlResponseAssertSigned = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_assertion_response.xml.base64'));
        $this->assertTrue(Utils::validateSign($xmlResponseAssertSigned, $cert));
        $this->assertTrue(Utils::validateSign($xmlResponseAssertSigned, null, $fingerprint));

        $xmlResponseDoubleSigned = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/double_signed_response.xml.base64'));
        $this->assertTrue(Utils::validateSign($xmlResponseDoubleSigned, $cert));
        $this->assertTrue(Utils::validateSign($xmlResponseDoubleSigned, null, $fingerprint));

        $dom = new DOMDocument();
        $dom->loadXML($xmlResponseMsgSigned);
        $this->assertTrue(Utils::validateSign($dom, $cert));

        $dom->firstChild->firstChild->nodeValue = 'https://example.com/other-idp';
        try {
            $this->assertFalse(Utils::validateSign($dom, $cert));
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Reference validation failed', $e->getMessage());
        }

        $dom2 = new DOMDocument();
        $dom2->loadXML($xmlResponseMsgSigned);
        $assertElem = $dom2->firstChild->firstChild->nextSibling->nextSibling;
        $this->assertTrue(Utils::validateSign($assertElem, $cert));

        $dom3 = new DOMDocument();
        $dom3->loadXML($xmlResponseMsgSigned);
        $dom3->firstChild->firstChild->nodeValue = 'https://example.com/other-idp';
        $assertElem2 = $dom3->firstChild->firstChild->nextSibling->nextSibling;
        try {
            $this->assertTrue(Utils::validateSign($assertElem2, $cert));
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Reference validation failed', $e->getMessage());
        }

        $invalidFingerprint = 'afe71c34ef740bc87434be13a2263d31271da1f9';
        $this->assertFalse(Utils::validateSign($xmlMetadataSigned, null, $invalidFingerprint));

        $noSigned = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/no_signature.xml.base64'));
        try {
            $this->assertFalse(Utils::validateSign($noSigned, $cert));
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Cannot locate Signature Node', $e->getMessage());
        }

        $noKey = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/no_key.xml.base64'));
        try {
            $this->assertFalse(Utils::validateSign($noKey, $cert));
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('We have no idea about the key', $e->getMessage());
        }

        $signatureWrapping = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/invalids/signature_wrapping_attack.xml.base64'));
        try {
            $this->assertFalse(Utils::validateSign($signatureWrapping, $cert));
            $this->fail('Exception was not raised');
        } catch (Exception $e) {
            $this->assertStringContainsString('Reference URI identifies multiple nodes', $e->getMessage());
        }
    }

    /**
     * xmlseclibs 5 only accepts SHA-2 signatures and digests by default. The toolkit keeps
     * accepting the algorithms that it signs with, SHA-1 and RIPEMD-160 included, and only those
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     * @covers OneLogin\Saml2\Utils::addSign
     * @covers OneLogin\Saml2\Utils::isSupportedSigningAlgorithm
     */
    public function testValidateSignAlgorithms()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $key = $settings->getSPkey();
        $cert = $settings->getSPcert();
        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/requests/authn_request.xml.base64'));

        $signAlgorithms = array(XMLSecurityKey::RSA_SHA1, XMLSecurityKey::RSA_SHA256, XMLSecurityKey::RSA_SHA384, XMLSecurityKey::RSA_SHA512);
        $digestAlgorithms = array(XMLSecurityDSig::SHA1, XMLSecurityDSig::SHA256, XMLSecurityDSig::SHA384, XMLSecurityDSig::SHA512, XMLSecurityDSig::RIPEMD160);

        foreach ($signAlgorithms as $signAlgorithm) {
            $this->assertTrue(Utils::isSupportedSigningAlgorithm($signAlgorithm));
            foreach ($digestAlgorithms as $digestAlgorithm) {
                $signed = Utils::addSign($xml, $key, $cert, $signAlgorithm, $digestAlgorithm);
                $this->assertStringContainsString('<ds:SignatureMethod Algorithm="' . $signAlgorithm . '"/>', $signed);
                $this->assertStringContainsString('<ds:DigestMethod Algorithm="' . $digestAlgorithm . '"/>', $signed);
                $this->assertTrue(Utils::validateSign($signed, $cert), "$signAlgorithm, $digestAlgorithm");

                $modified = str_replace('AssertionConsumerServiceURL="http://example.com/acs"', 'AssertionConsumerServiceURL="http://evil.example.com/acs"', $signed, $count);
                $this->assertSame(1, $count);
                try {
                    Utils::validateSign($modified, $cert);
                    $this->fail('Exception was not raised');
                } catch (Exception $e) {
                    $this->assertEquals('Reference validation failed', $e->getMessage(), "$signAlgorithm, $digestAlgorithm");
                }
            }
        }

        // Any other algorithm is rejected before the signature is processed, also the ones that xmlseclibs supports
        $signed = Utils::addSign($xml, $key, $cert);
        $notSupported = array(XMLSecurityKey::RSA_1_5, XMLSecurityKey::RSA_SHA256_MGF1, XMLSecurityKey::ECDSA_SHA256, XMLSecurityKey::HMAC_SHA1);
        foreach ($notSupported as $algorithm) {
            $this->assertFalse(Utils::isSupportedSigningAlgorithm($algorithm));

            $modified = str_replace('<ds:SignatureMethod Algorithm="' . XMLSecurityKey::RSA_SHA256 . '"/>', '<ds:SignatureMethod Algorithm="' . $algorithm . '"/>', $signed, $count);
            $this->assertSame(1, $count);
            try {
                Utils::validateSign($modified, $cert);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('Unsupported signing algorithm.', $e->getMessage(), $algorithm);
            }
        }
    }

    /**
     * A certificate that can not verify the signature (its key is not an RSA one) is not a
     * valid one, and the rest of the certificates are still tried. xmlseclibs 5 throws an
     * Exception when a verification can not be completed, where xmlseclibs 4 returned -1.
     * For the certificate of another RSA key it returns 0
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSignWithCertOfOtherKeyType()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();
        $cert = $idpData['x509cert'];
        $ecCert = file_get_contents(TEST_ROOT . '/data/misc/ec.crt');

        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_message_response.xml.base64'));
        $this->assertTrue(Utils::validateSign($xml, $cert));
        $this->assertFalse(Utils::validateSign($xml, $ecCert));
        $this->assertFalse(Utils::validateSign($xml, null, null, 'sha1', null, array($ecCert)));
        $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($ecCert, $cert)));
        $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($cert, $ecCert)));

        // The certificate of another RSA key: the signature does not match (no Exception)
        $otherCert = file_get_contents(TEST_ROOT . '/data/misc/rsa2.crt');
        $this->assertFalse(Utils::validateSign($xml, $otherCert));
        $this->assertFalse(Utils::validateSign($xml, null, null, 'sha1', null, array($otherCert, $ecCert)));
        $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($otherCert, $ecCert, $cert)));

        // The fingerprint of the certificate of the KeyInfo matches, but its key can not verify the signature
        $ecKeyInfo = '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . Utils::formatCert($ecCert, false) . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>';
        $this->assertFalse(Utils::validateSign($this->replaceKeyInfo($xml, $ecKeyInfo), null, Utils::calculateX509Fingerprint($ecCert)));

        // A SignatureValue that is not Base64
        $notBase64 = preg_replace('#<ds:SignatureValue>[^<]+</ds:SignatureValue>#', '<ds:SignatureValue>not base64!</ds:SignatureValue>', $xml, 1, $count);
        $this->assertSame(1, $count);
        $this->assertFalse(Utils::validateSign($notBase64, $cert));
    }

    /**
     * A certificate of the IdP that xmlseclibs can not load does not stop the validation: the
     * rest of the certificates are still tried, and the Exception of xmlseclibs is thrown only
     * when none of them verifies the signature. xmlseclibs 5.0.3 does not load a certificate
     * whose RSA key has more than 16384 bits
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSignWithCertThatCanNotBeLoaded()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();
        $cert = $idpData['x509cert'];
        $otherCert = file_get_contents(TEST_ROOT . '/data/misc/rsa2.crt');
        $bigCert = file_get_contents(TEST_ROOT . '/data/misc/rsa16392.crt');
        $notACert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_message_response.xml.base64'));

        foreach (array($bigCert, $notACert) as $badCert) {
            $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($badCert, $cert)));
            $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($cert, $badCert)));
            $this->assertTrue(Utils::validateSign($xml, null, null, 'sha1', null, array($otherCert, $badCert, $cert)));

            // None of the certificates of the IdP verifies the signature
            $notValid = array(
                array($badCert, null),
                array(null, array($badCert)),
                array(null, array($badCert, $otherCert)),
                array(null, array($otherCert, $badCert))
            );
            foreach ($notValid as list($singleCert, $multiCerts)) {
                try {
                    Utils::validateSign($xml, $singleCert, null, 'sha1', null, $multiCerts);
                    $this->fail('Exception was not raised');
                } catch (Exception $e) {
                    $this->assertEquals('Unable to extract certificate', $e->getMessage());
                }
            }
        }
    }

    /**
     * A processing instruction after the root element is not part of what the Signature of that
     * element covers. xmlseclibs 4 and older included it in the digest, so the signatures that
     * they created over such a document are not valid
     *
     * @covers OneLogin\Saml2\Utils::addSign
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSignProcessingInstructionAfterRoot()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $cert = $settings->getSPcert();
        $processingInstruction = '<?pi after?>';

        $xml = rtrim(file_get_contents(TEST_ROOT . '/data/metadata/metadata_settings1.xml')) . $processingInstruction;
        $signed = Utils::addSign($xml, $settings->getSPkey(), $cert);
        $this->assertStringContainsString($processingInstruction, $signed);
        $this->assertTrue(Utils::validateSign($signed, $cert));
        $this->assertTrue(Utils::validateSign(str_replace($processingInstruction, '', $signed), $cert));

        // The same document, signed with xmlseclibs 4.0.2
        $signedByXmlseclibs4 = file_get_contents(TEST_ROOT . '/data/metadata/signed_metadata_xmlseclibs4_pi_after_root.xml');
        $this->assertStringContainsString($processingInstruction, $signedByXmlseclibs4);
        foreach (array($signedByXmlseclibs4, str_replace($processingInstruction, '', $signedByXmlseclibs4)) as $document) {
            try {
                Utils::validateSign($document, $cert);
                $this->fail('Exception was not raised');
            } catch (Exception $e) {
                $this->assertEquals('Reference validation failed', $e->getMessage());
            }
        }
    }

    /**
     * Runs the callable failing on any PHP error that the code of the toolkit raises, deprecations
     * included. Without it the failure of the code that is checked here depends on zend.assertions
     * (an assertion that fails is a warning on PHP 7 and an Error on PHP 8, but with the assertions
     * disabled, as in production, the same code only emits a deprecation on PHP 8.1 and later).
     * The errors of the libraries are not the ones that are checked (xmlseclibs 3 emits a warning
     * when the certificate of a KeyInfo can not be read, xmlseclibs 4 throws an Exception).
     *
     * @param callable $callable
     *
     * @return mixed The value returned by the callable
     */
    private function withPhpErrorsAsExceptions(callable $callable)
    {
        $srcDir = dirname(TEST_ROOT) . '/src/';
        $toException = function ($severity, $message, $file, $line) use ($srcDir) {
            if (strpos($file, $srcDir) !== 0) {
                return true;
            }
            throw new \ErrorException($message, 0, $severity, $file, $line);
        };
        set_error_handler($toException);
        try {
            return $callable();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * @param string      $xml     Signed XML
     * @param string|null $keyInfo KeyInfo (as XML) that replaces the one of the first Signature of the document, null to remove it
     *                             (the KeyInfo of a Signature inside the signed content is signed by the other Signature, so it is not touched)
     *
     * @return string The XML (as a received message, so it is parsed again by validateSign)
     */
    private function replaceKeyInfo($xml, $keyInfo = null)
    {
        $dom = new DOMDocument();
        $dom->loadXML($xml);

        $signature = $dom->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
        $keyInfos = $signature->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'KeyInfo');
        for ($i = $keyInfos->length - 1; $i >= 0; $i--) {
            $oldKeyInfo = $keyInfos->item($i);
            if ($keyInfo !== null) {
                $fragment = $dom->createDocumentFragment();
                $this->assertTrue($fragment->appendXML(preg_replace('/^<ds:KeyInfo/', '<ds:KeyInfo xmlns:ds="' . XMLSecurityDSig::XMLDSIGNS . '"', $keyInfo)));
                $oldKeyInfo->parentNode->replaceChild($fragment, $oldKeyInfo);
            } else {
                $oldKeyInfo->parentNode->removeChild($oldKeyInfo);
            }
        }

        return $dom->saveXML();
    }

    /**
     * KeyInfo is not covered by the signature, so a message can be received without it. With the
     * certificate of the IdP configured the signature is validated, and if only the fingerprint
     * is configured there is no certificate to compare it with, so the signature is not valid
     * (and it is not an error that can not be caught as an Exception)
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSignWithoutKeyInfo()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();
        $cert = $idpData['x509cert'];
        $fingerprint = Utils::calculateX509Fingerprint($cert);
        $fingerprint256 = Utils::calculateX509Fingerprint($cert, 'sha256');

        $signedXmls = array(
            'metadata' => file_get_contents(TEST_ROOT . '/data/metadata/signed_metadata_settings1.xml'),
            'message' => base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_message_response.xml.base64')),
            'assertion' => base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_assertion_response.xml.base64')),
            'double signed' => base64_decode(file_get_contents(TEST_ROOT . '/data/responses/double_signed_response.xml.base64')),
        );
        foreach ($signedXmls as $name => $xml) {
            // Control: the KeyInfo that this test writes is a valid one
            $withKeyInfo = $this->replaceKeyInfo($xml, '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . $settingsInfo['idp']['x509cert'] . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>');
            $this->assertTrue(Utils::validateSign($withKeyInfo, null, $fingerprint), "$name, with KeyInfo");

            $noKeyInfo = $this->replaceKeyInfo($xml);
            // The metadata and the double signed response have other KeyInfo (the ones that are signed), the Signature that is validated has none
            $dom = new DOMDocument();
            $dom->loadXML($noKeyInfo);
            $signature = $dom->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->item(0);
            $this->assertEquals(0, $signature->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'KeyInfo')->length, $name);

            $this->assertTrue(Utils::validateSign($noKeyInfo, $cert), "$name, certificate");
            $this->assertTrue(Utils::validateSign($noKeyInfo, null, null, 'sha1', null, array($cert)), "$name, certificates");
            $validateWithFingerprint = function () use ($noKeyInfo, $fingerprint) {
                return Utils::validateSign($noKeyInfo, null, $fingerprint);
            };
            $this->assertFalse($this->withPhpErrorsAsExceptions($validateWithFingerprint), "$name, fingerprint");
            $validateWithFingerprint256 = function () use ($noKeyInfo, $fingerprint256) {
                return Utils::validateSign($noKeyInfo, null, $fingerprint256, 'sha256');
            };
            $this->assertFalse($this->withPhpErrorsAsExceptions($validateWithFingerprint256), "$name, sha256 fingerprint");
        }
    }

    /**
     * The KeyInfo can be changed by anybody (it is not signed), so whatever it contains the
     * validation by fingerprint fails as an Exception or returns false, and only the
     * certificate that matches the fingerprint can be used to verify the signature
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateSignWithUnusableKeyInfo()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();
        $fingerprint = Utils::calculateX509Fingerprint($idpData['x509cert']);
        $xml = base64_decode(file_get_contents(TEST_ROOT . '/data/responses/signed_message_response.xml.base64'));

        $keyInfos = array(
            'empty' => '<ds:KeyInfo/>',
            'empty X509Data' => '<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>',
            'empty X509Certificate' => '<ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo>',
            'blank X509Certificate' => '<ds:KeyInfo><ds:X509Data><ds:X509Certificate> </ds:X509Certificate></ds:X509Data></ds:KeyInfo>',
            'not base64 X509Certificate' => '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>not a certificate!</ds:X509Certificate></ds:X509Data></ds:KeyInfo>',
            'not a certificate X509Certificate' => '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . base64_encode('not a certificate') . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>',
            'X509SubjectName only' => '<ds:KeyInfo><ds:X509Data><ds:X509SubjectName>CN=feide.erlang.no</ds:X509SubjectName></ds:X509Data></ds:KeyInfo>',
            'KeyName only' => '<ds:KeyInfo><ds:KeyName>key</ds:KeyName></ds:KeyInfo>',
            'KeyValue only' => '<ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>',
        );
        foreach ($keyInfos as $name => $keyInfo) {
            $modifiedXml = $this->replaceKeyInfo($xml, $keyInfo);

            // An Error (TypeError, AssertionError...) is not caught here, it fails the test, and a PHP error fails it too
            $validate = function () use ($modifiedXml, $fingerprint) {
                return Utils::validateSign($modifiedXml, null, $fingerprint);
            };
            try {
                $result = $this->withPhpErrorsAsExceptions($validate);
            } catch (\ErrorException $e) {
                throw $e;
            } catch (Exception $e) {
                $result = false;
            }
            $this->assertFalse($result, $name);
        }
    }

    /**
     * Tests the validateBinarySign method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignIsValid()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLRequest';
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLRequest=' . urlencode('fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE='). '&RelayState='.urlencode('_1037fbc88ec82ce8e770b2bed1119747bb812a07e6') . '&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature=' . urlencode('L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrc');
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        unset($_SERVER['QUERY_STRING']);
        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLResponse';
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLResponse='.urlencode('fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A').'&RelayState='.urlencode('https://pitbulk.no-ip.org/newonelogin/demo1/index.php').'&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature='.urlencode('vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA=');
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));
    }

    /**
     * Tests the validateBinarySign method of the Utils
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignIsValidx509certMulti()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings6.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLRequest';
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLRequest=' . urlencode('fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE='). '&RelayState='.urlencode('_1037fbc88ec82ce8e770b2bed1119747bb812a07e6') . '&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature=' . urlencode('L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrc');
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        unset($_SERVER['QUERY_STRING']);
        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLResponse';
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLResponse='.urlencode('fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A').'&RelayState='.urlencode('https://pitbulk.no-ip.org/newonelogin/demo1/index.php').'&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature='.urlencode('vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA=');
        $this->assertTrue(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case where the signature is wrong
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignSignatureWrong()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'WRONGL2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLRequest';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'WRONGvfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        $retrieveParametersFromServer = false;
        $messageType = 'SAMLResponse';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case where the cert is wrong
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignCertWrong()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settingsInfo['idp']['x509cert'] = 'MIICZDCCAc2gAwIBAgIBADANBgkqhkiG9w0BAQ0FADBPMQswCQYDVQQGEwJ1czEUMBIGA1UECAwLZXhhbXBsZS5jb20xFDASBgNVBAoMC2V4YW1wbGUuY29tMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0yNTA1MjQyMjUyNTlaFw0zNTA1MjIyMjUyNTlaME8xCzAJBgNVBAYTAnVzMRQwEgYDVQQIDAtleGFtcGxlLmNvbTEUMBIGA1UECgwLZXhhbXBsZS5jb20xFDASBgNVBAMMC2V4YW1wbGUuY29tMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQD4pXDtSHXYCBA7j5Rc5v+Eh1QigIN2BPXcLtzvaQL5ajifXoQsXuSkcO3Rg7kcTVFcSjhtvM7/NUDq8yEq5g6cYCbdJHXCPH2xkotS57YWkY8zYohOuSa8LNLNeBVTcngQqLbprjgUAXjyXq8rlXu80lNgMw8eo7MbQCQpgC4VqwIDAQABo1AwTjAdBgNVHQ4EFgQUmPov0WxzvYUtCluz0AEFFWIx/NYwHwYDVR0jBBgwFoAUmPov0WxzvYUtCluz0AEFFWIx/NYwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQ0FAAOBgQCHTsdA7LbSeDRiqqOHw+50ncIFCC2s4m6qBaxNrwSSyhoZKWhyUNxfnKIB4s/jaQxITn6U8hvuEv6e3Ews+07j4yIISF2SWefStAf8P/7Rt+qHQiV2zcE/RzxW4Trvav1dIfjqF26hOPQqGVnAKGP8wcjsEhwxUVOLP6EUTIoH3A==';
        $settings = new Settings($settingsInfo);

        $idpData = $settings->getIdPData();
        $retrieveParametersFromServer = false;

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        $messageType = 'SAMLRequest';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        $messageType = 'SAMLResponse';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case removed element, ex RelayState
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignRemovedParam()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);

        $idpData = $settings->getIdPData();
        $retrieveParametersFromServer = false;

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        unset($getData['RelayState']);
        $messageType = 'SAMLRequest';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer));

        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        unset($getData2['RelayState']);
        $messageType = 'SAMLResponse';
        $this->assertFalse(Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer));
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case No Query String
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignNoQueryString()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);

        $idpData = $settings->getIdPData();
        $retrieveParametersFromServer = true;

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        unset($getData['RelayState']);
        $messageType = 'SAMLRequest';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "No query string provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        unset($getData2['RelayState']);
        $messageType = 'SAMLResponse';
        try {
            Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "No query string provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case No Cert
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignNoCert()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);

        $idpData = $settings->getIdPData();
        unset($idpData['x509cert']);

        $retrieveParametersFromServer = false;

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );
        $messageType = 'SAMLRequest';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "In order to validate the sign on the Logout Request, the x509cert of the IdP is required";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $getData2 = array(
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );
        $messageType = 'SAMLResponse';
        try {
            Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "In order to validate the sign on the Logout Response, the x509cert of the IdP is required";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }
    }


    /**
     * Tests the validateBinarySign method of the Utils
     * Case Invalid Parameters: Ex. SAMLRequest and SAMLResponse present at the same time
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignReqAndRes()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings1.php';

        $settings = new Settings($settingsInfo);

        $idpData = $settings->getIdPData();
        $retrieveParametersFromServer = false;

        unset($_SERVER['QUERY_STRING']);
        $getData = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => '_1037fbc88ec82ce8e770b2bed1119747bb812a07e6',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrcTsSFlYYbcqr/g5Kdcgg='
        );

        $messageType = 'SAMLRequest';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Both SAMLRequest and SAMLResponse provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLRequest=' . urlencode('fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE='). '&RelayState='.urlencode('_1037fbc88ec82ce8e770b2bed1119747bb812a07e6') . '&SAMLResponse=' . urlencode('fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A') . '&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature=' . urlencode('L2YrP7Ngms1ew8va4drALt9bjK4ZInIS8V6W3HUSlvW/Hw2VD93vy1jPdDBsrRt8cLIuAkkHatemiq1bbgWyrGqlbX5VA/klRYJvHVowfUh2vuf8s17bdFWUOlsTWXxKaA2lJl93MnzJQsZrfVeCqJrc');
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Both SAMLRequest and SAMLResponse provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $getData2 = array(
            'SAMLRequest' => 'fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=',
            'SAMLResponse' => 'fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A',
            'RelayState' => 'https://pitbulk.no-ip.org/newonelogin/demo1/index.php',
            'SigAlg' => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
            'Signature' => 'vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA='
        );

        $messageType = 'SAMLResponse';
        $retrieveParametersFromServer = false;
        try {
            Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Both SAMLRequest and SAMLResponse provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $retrieveParametersFromServer = true;
        $_SERVER['QUERY_STRING'] = 'SAMLRequest='. urlencode('fZJNa+MwEIb/ivHdiTyyZEskhkJYCPQDtmUPvQRZHm8NtqRKMuTnr2J3IbuHXsQwM887My86BDVPTj7a33aJP/FzwRCz6zyZINfKMV+8kVaFMUijZgwyavn68PQoYUek8zZabaf8DvmeUCGgj6M1eXY+HfOLILwHVQ+MK1ozrBG7itQcKzpQ3pQCdDU0DdQIefYLfUjkMU9CCQ9hwbMJUZmYUqSsCkILIG8ll8Alg/c8O6VrRqPiSn3E6OR+H+IyDDtt5z2a3tnRxHAXhSns3IfLs2cbX8yLfxgi+iQvBC2IKKB8g1JWm3x7uN0r10V8+yU/9m6HVzW7Cdchh/1900Y8J1vOp+yH9bOK3/t1y4x9MaytMnplwogm5u1l6KDrgUHFGeVEU92xUlCkrOZMNITr9LIUdvprhW3qtoKTrxhuZp5Nj9f2gn0D0IPQyfnkPlOEQpO0uko1DDSBqqtEl+aITew//m/yn2/U/gE=') . '&SAMLResponse='.urlencode('fZJva8IwEMa/Ssl7TZrW/gnqGHMMwSlM8cXeyLU9NaxNQi9lfvxVZczB5ptwSe733MPdjQma2qmFPdjOvyE5awiDU1MbUpevCetaoyyQJmWgQVK+VOvH14WSQ6Fca70tbc1ukPsEEGHrtTUsmM8mbDfKUhnFci8gliGINI/yXIAAiYnsw6JIRgWWAKlkwRZb6skJ64V6nKjDuSEPxvdPIowHIhpIsQkTFaYqSt9ZMEPy2oC/UEfvHSnOnfZFV38MjR1oN7TtgRv8tAZre9CGV9jYkGtT4Wnoju6Bauprme/ebOyErZbPi9XLfLnDoohwhHGc5WVSVhjCKM6rBMpYQpWJrIizfZ4IZNPxuTPqYrmd/m+EdONqPOfy8yG5rhxv0EMFHs52xvxWaHyd3tqD7+j37clWGGyh7vD+POiSrdZdWSIR49NrhR9R/teGTL8A').'&RelayState='.urlencode('https://pitbulk.no-ip.org/newonelogin/demo1/index.php').'&SigAlg='.urlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1').'&Signature='.urlencode('vfWbbc47PkP3ejx4bjKsRX7lo9Ml1WRoE5J5owF/0mnyKHfSY6XbhO1wwjBV5vWdrUVX+xp6slHyAf4YoAsXFS0qhan6txDiZY4Oec6yE+l10iZbzvie06I4GPak4QrQ4gAyXOSzwCrRmJu4gnpeUxZ6IqKtdrKfAYRAcVfNKGA=');
        try {
            Utils::validateBinarySign($messageType, $getData2, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Both SAMLRequest and SAMLResponse provided";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }
    }

    /**
     * Tests the validateBinarySign method of the Utils
     * Case Invalid Parameters: Ex. Duplicated Parameters
     *
     * @covers OneLogin\Saml2\Utils::validateSign
     */
    public function testValidateBinarySignDuplicatedParameters()
    {
        $settingsDir = TEST_ROOT .'/settings/';
        include $settingsDir.'settings6.php';

        $settings = new Settings($settingsInfo);
        $idpData = $settings->getIdPData();

        $getData = array();
        $retrieveParametersFromServer = true;
        $messageType = 'SAMLRequest';

        $_SERVER['QUERY_STRING'] = 'SAMLRequest=xxx&SAMLRequest=yyy';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Duplicate parameter in query string";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $_SERVER['QUERY_STRING'] = 'SAMLResponse=xxx&SAMLResponse=yyy';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Duplicate parameter in query string";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $_SERVER['QUERY_STRING'] = 'RelayState=xxx&RelayState=yyy';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Duplicate parameter in query string";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }

        $_SERVER['QUERY_STRING'] = 'SigAlg=xxx&SigAlg=yyy';
        try {
            Utils::validateBinarySign($messageType, $getData, $idpData, $retrieveParametersFromServer);
            $this->fail('Error was not raised');
        } catch (Exception $e) {
            $expectedMessage = "Duplicate parameter in query string";
            $this->assertEquals($expectedMessage, $e->getMessage());
        }
    }
}
