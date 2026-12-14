// Provider boundary for synthetic laboratory fixtures only.
import java.util.Arrays;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.modes.*;
import org.bouncycastle.crypto.params.*;
public final class Provider {
  public static byte[] run(int id, boolean enc, byte[] key, byte[] iv,
                           byte[] src) throws Exception {
    CipherParameters param =
        id == 121 ? new RC5Parameters(key, 12) : new KeyParameter(key);
    Object engine = switch (id) {
case 1 -> new DESedeEngine();
case 8 -> new AESEngine();
case 10 -> new AESEngine();
case 11 -> new AESEngine();
case 21 -> new ARIAEngine();
case 31 -> new BlowfishEngine();
case 34 -> new CamelliaEngine();
case 35 -> new CAST5Engine();
case 36 -> new CAST6Engine();
case 49 -> new DESEngine();
case 66 -> new GOST28147Engine();
case 76 -> new IDEAEngine();
case 83 -> new GOST3412_2015Engine();
case 85 -> new LEAEngine();
case 101 -> new NoekeonEngine();
case 119 -> new RC2Engine();
case 121 -> new RC532Engine();
case 122 -> new RC6Engine();
case 124 -> new RijndaelEngine();
case 140 -> new SEEDEngine();
case 141 -> new SerpentEngine();
case 146 -> new SkipjackEngine();
case 147 -> new SM4Engine();
case 156 -> new TEAEngine();
case 157 -> new ThreefishEngine(256);
case 162 -> new TwofishEngine();
case 169 -> new XTEAEngine();
case 38 -> new ChaChaEngine(12);
case 39 -> new ChaCha7539Engine();
case 41 -> new ChaChaEngine(8);
case 67 -> new Grainv1Engine();
case 68 -> new Grain128Engine();
case 71 -> new HC128Engine();
case 72 -> new HC256Engine();
case 120 -> new RC4Engine();
case 136 -> new Salsa20Engine();
case 165 -> new VMPCEngine();
case 168 -> new XSalsa20Engine();
case 172 -> new Zuc128Engine();
case 22 -> new AsconEngine(AsconEngine.AsconParameters.ascon128);
case 23 -> new AsconEngine(AsconEngine.AsconParameters.ascon128a);
case 24 -> new AsconAEAD128();
case 54 -> new ElephantEngine(ElephantEngine.ElephantParameters.elephant200);
case 64 -> new GiftCofbEngine();
case 78 -> new ISAPEngine(ISAPEngine.IsapType.ISAP_A_128A);
case 108 -> new PhotonBeetleEngine(PhotonBeetleEngine.PhotonBeetleParameters.pb128);
case 125 -> new RomulusEngine(RomulusEngine.RomulusParameters.RomulusN);
case 138 -> new SparkleEngine(SparkleEngine.SparkleParameters.SCHWAEMM256_128);
case 167 -> new XoodyakEngine();
case 148 -> new CCMBlockCipher(new SM4Engine());
case 149 -> new GCMBlockCipher(new SM4Engine());
case 17 -> new GCMSIVBlockCipher();
case 51 -> new EAXBlockCipher(new AESEngine());
case 103 -> new OCBBlockCipher(new AESEngine(),new AESEngine());
case 14,15,37 -> new CCMBlockCipher(new AESEngine());
default -> throw new IllegalArgumentException();};
byte[] out=new byte[src.length];
if(engine instanceof BlockCipher b){
 b.init(enc,param);
 for(int j=0;j<src.length;j+=b.getBlockSize()) b.processBlock(src,j,out,j);
 return out;
}
if(engine instanceof StreamCipher b){
 int w=switch(id){case 38 -> 8;
case 39 -> 12;
case 41 -> 8;
case 67 -> 8;
case 68 -> 12;
case 71 -> 16;
case 72 -> 32;
case 120 -> 0;
case 136 -> 8;
case 165 -> 16;
case 168 -> 24;
case 172 -> 16;

 default -> throw new IllegalArgumentException();};
 b.init(enc,w==0?param:new ParametersWithIV(param,iv,0,w));
  b.processBytes(src, 0, src.length, out, 0);
  return out;
}
AEADCipher a = (AEADCipher)engine;
if (id != 148 && id != 149 && id != 17 && id != 51 && id != 103 && id != 14 &&
    id != 15 && id != 37)
  param = new ParametersWithIV(
      param, iv, 0,
      (int)engine.getClass().getMethod("getIVBytesSize").invoke(engine));
else
  param = new AEADParameters((KeyParameter)param, id == 15 ? 64 : 128,
                             Arrays.copyOf(iv, 12));
a.init(enc, param);
out = new byte[a.getOutputSize(src.length)];
int used = a.processBytes(src, 0, src.length, out, 0);
used += a.doFinal(out, used);
return Arrays.copyOf(out, used);
  }
}
