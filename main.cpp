// -------------------------------------------------------------
//  S‑DES completo – geração de chaves + cifra/decifra de 8 bits
// -------------------------------------------------------------
#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>

using namespace std;
// ---------- util: XOR de duas strings de bits ----------
string xorBits(const string& a, const string& b) {
    if (a.size() != b.size())
        throw invalid_argument("xorBits: tamanhos diferentes");
    string out;
    out.reserve(a.size());
    for (size_t i = 0; i < a.size(); ++i)
        out.push_back(a[i] == b[i] ? '0' : '1');
    return out;
}

// ---------- permutação genérica ----------
string permutacaoFixa(const string& bits, const vector<int>& perm) {
    if (perm.empty()) return "";
    string out;
    out.reserve(perm.size());
    for (int idx : perm) {
        if (idx < 0 || idx >= static_cast<int>(bits.size()))
            throw out_of_range("permutacaoFixa: índice fora do intervalo");
        out.push_back(bits[idx]);
    }
    return out;
}

// ---------- inversa (debug) ----------
string permutacaoFixaInversa(const string& permuted,const vector<int>& perm) {
    if (perm.size() != permuted.size())
        throw invalid_argument("permutacaoFixaInversa: tamanhos incompatíveis");
    string original(permuted.size(), '\0');
    for (size_t i = 0; i < perm.size(); ++i) {
        int idx = perm[i];
        if (idx < 0 || idx >= static_cast<int>(perm.size()))
            throw out_of_range("permutacaoFixaInversa: índice fora do intervalo");
        original[idx] = permuted[i];
    }
    return original;
}

// ---------- deslocamento circular ----------
string leftShiftHalf(const string& half, int n) {
    const int LEN = 5;
    if (half.size() != LEN)
        throw invalid_argument("leftShiftHalf: metade deve ter 5 bits");
    n %= LEN;
    return half.substr(n) + half.substr(0, n);
}

string LS(const string& key10, int n) {
    if (key10.size() != 10)
        throw invalid_argument("LS: chave deve ter 10 bits");
    return leftShiftHalf(key10.substr(0,5), n) +
           leftShiftHalf(key10.substr(5,5), n);
}

// ---------- P8 (sub‑chaves) ----------
string aplicarP8(const string& key10) {
    static const vector<int> P8 = {5,2,6,3,7,4,9,8};
    return permutacaoFixa(key10, P8);
}

// ---------- P8 para dados de 8 bits ----------
string aplicarP8Bloco(const string& bloco) {
    static const vector<int> P8bloco = {3,0,4,1,5,2,7,6};
    return permutacaoFixa(bloco, P8bloco);
}

// ---------- Função F ----------
string functionF(const string& R4, const string& subKey) {
    if (R4.size() != 4 || subKey.size() != 8)
        throw invalid_argument("functionF: tamanhos inválidos");

    static const vector<int> EP = {3,0,1,2, 1,2,3,0};
    string expanded = permutacaoFixa(R4, EP);
    expanded = xorBits(expanded, subKey);

    const string left4  = expanded.substr(0,4);
    const string right4 = expanded.substr(4,4);

    auto sBox = [](const string& in, const int box[4][4]) -> string {
        int row = (in[0]-'0')*2 + (in[3]-'0');
        int col = (in[1]-'0')*2 + (in[2]-'0');
        int v   = box[row][col];
        return string{ char('0'+((v>>1)&1)), char('0'+(v&1)) };
    };
    static const int S0[4][4] = {
        {1,0,3,2}, {3,2,1,0}, {0,2,1,3}, {3,1,3,2}
    };
    static const int S1[4][4] = {
        {0,1,2,3}, {2,0,1,3}, {3,0,1,0}, {2,1,0,3}
    };

    string sOut = sBox(left4, S0) + sBox(right4, S1);
    static const vector<int> P4 = {1,3,2,0};
    return permutacaoFixa(sOut, P4);
}

// ---------- rodada Feistel ----------
void feistelRound(string& L, string& R, const string& subKey, bool swap) {
    string f = functionF(R, subKey);
    string newL = xorBits(L, f);
    if (swap) { L = R; R = newL; }
    else      { L = newL; }
}

// ---------- cifrar 8 bits ----------
string encrypt8(const string& block8, const string& K1, const string& K2) {
    if (block8.size() != 8)
        throw invalid_argument("encrypt8: bloco deve ter 8 bits");
    string L = block8.substr(0,4);
    string R = block8.substr(4,4);
    feistelRound(L, R, K1, true);   //Primeira rodada de Feistel
    feistelRound(L, R, K2, false);  // Segunda rodada de Feistel
    return L + R;  
}

// ---------- decifrar 8 bits ----------
string decrypt8(const string& cipher8, const string& K1, const string& K2) {
    return encrypt8(cipher8, K2, K1); 
}

// ---------- Modo ECB ----------
void encryptECB(vector<string>& blocks, const string& K1, const string& K2) {
    for (auto& block : blocks) {
        block = encrypt8(block, K1, K2);
    }
}

void printEncryptedMessageECB(const vector<string>& blocks) {
    cout << "Encrypted Message (ECB Mode): " << endl;
    for (const auto& block : blocks) {
        cout << block << " ";
    }
    cout << endl;
}

// ---------- Modo CBC ----------
void encryptCBC(vector<string>& blocks, const string& K1, const string& K2, const string& IV) {
    string previousBlock = IV;
    for (auto& block : blocks) {
        block = xorBits(block, previousBlock);  // XOR com o bloco anterior ou IV
        block = encrypt8(block, K1, K2);       // Encripta
        previousBlock = block;                 // Atualiza o bloco anterior
    }
}

void printEncryptedMessageCBC(const vector<string>& blocks) {
    cout << "Encrypted Message (CBC Mode): " << endl;
    for (const auto& block : blocks) {
        cout << block << " ";
    }
    cout << endl;
}

// ---------- main ----------
int main() {
    const string key10 = "1010000010";
    const vector<int> P10 = {2, 4, 1, 6, 3, 9, 0, 8, 7, 5};

    string kP10 = permutacaoFixa(key10, P10);
    string K1   = aplicarP8(LS(kP10, 1));
    string K2   = aplicarP8(LS(kP10, 3));

    string bloco = "11010111";
    string blocoPerm = aplicarP8Bloco(bloco);

    string cifrado   = encrypt8(bloco, K1, K2);
    string decifrado = decrypt8(cifrado, K1, K2);

    cout << "Bloco original : " << bloco       << '\n'
              << "Bloco P8 (demo): " << blocoPerm   << '\n'
              << "Cifrado        : " << cifrado     << '\n'
              << "Decifrado      : " << decifrado   << '\n'
              << "K1             : " << K1          << '\n'
              << "K2             : " << K2          << '\n';

    // -------- mensagem de entrada (em blocos de 8 bits)
    vector<string> message = {"11010111", "01101100", "10111010", "11110000"};
    string IV = "01010101"; 

    // --------- modo ECB
    encryptECB(message, K1, K2);
    printEncryptedMessageECB(message);

    // --------- modo CBC
    vector<string> messageCBC = {"11010111", "01101100", "10111010", "11110000"};  
    encryptCBC(messageCBC, K1, K2, IV);
    printEncryptedMessageCBC(messageCBC);

    return 0;
}