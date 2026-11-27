// Auto-generated AdvSIMD mnemonic tables (capstone-verified).
#pragma once
#include <cstdint>
namespace dc { namespace arm64 {



// TS: kVecTSName[U][size][opc5] -> mnemonic ("" = unallocated)
static const char* const kVecTSName[2][4][32] = {
  {
    {"shadd","sqadd","srhadd","and","shsub","sqsub","cmgt","cmge","sshl","sqshl","srshl","sqrshl","smax","smin","sabd","saba","add","cmtst","mla","mul","smaxp","sminp","","addp","fmaxnm","fmla","fadd","fmulx","fcmeq","fmlal","fmax","frecps",},
    {"shadd","sqadd","srhadd","bic","shsub","sqsub","cmgt","cmge","sshl","sqshl","srshl","sqrshl","smax","smin","sabd","saba","add","cmtst","mla","mul","smaxp","sminp","sqdmulh","addp","fmaxnm","fmla","fadd","fmulx","fcmeq","","fmax","frecps",},
    {"shadd","sqadd","srhadd","orr","shsub","sqsub","cmgt","cmge","sshl","sqshl","srshl","sqrshl","smax","smin","sabd","saba","add","cmtst","mla","mul","smaxp","sminp","sqdmulh","addp","fminnm","fmls","fsub","","","fmlsl","fmin","frsqrts",},
    {"","sqadd","","orn","","sqsub","cmgt","cmge","sshl","sqshl","srshl","sqrshl","","","","","add","cmtst","","","","","","addp","fminnm","fmls","fsub","","","","fmin","frsqrts",},
  },
  {
    {"uhadd","uqadd","urhadd","eor","uhsub","uqsub","cmhi","cmhs","ushl","uqshl","urshl","uqrshl","umax","umin","uabd","uaba","sub","cmeq","mls","pmul","umaxp","uminp","","","fmaxnmp","fmlal2","faddp","fmul","fcmge","facge","fmaxp","fdiv",},
    {"uhadd","uqadd","urhadd","bsl","uhsub","uqsub","cmhi","cmhs","ushl","uqshl","urshl","uqrshl","umax","umin","uabd","uaba","sub","cmeq","mls","","umaxp","uminp","sqrdmulh","","fmaxnmp","","faddp","fmul","fcmge","facge","fmaxp","fdiv",},
    {"uhadd","uqadd","urhadd","bit","uhsub","uqsub","cmhi","cmhs","ushl","uqshl","urshl","uqrshl","umax","umin","uabd","uaba","sub","cmeq","mls","","umaxp","uminp","sqrdmulh","","fminnmp","fmlsl2","fabd","","fcmgt","facgt","fminp","",},
    {"","uqadd","","bif","","uqsub","cmhi","cmhs","ushl","uqshl","urshl","uqrshl","","","","","sub","cmeq","","","","","","","fminnmp","","fabd","","fcmgt","facgt","fminp","",},
  },
};

// MISC0: kVecMiscB0[U][size][opc5] -> mnemonic ("" = unallocated)
static const char* const kVecMiscB0[2][4][32] = {
  {
    {"saddl2","rev64","saddw2","rev16","ssubl2","saddlp","ssubw2","suqadd","addhn2","cls","sabal2","cnt","subhn2","sadalp","sabdl2","sqabs","smlal2","cmgt","","cmeq","smlsl2","cmlt","","abs","smull2","","","","pmull2","","","",},
    {"saddl2","rev64","saddw2","","ssubl2","saddlp","ssubw2","suqadd","addhn2","cls","sabal2","","subhn2","sadalp","sabdl2","sqabs","smlal2","cmgt","sqdmlal2","cmeq","smlsl2","cmlt","sqdmlsl2","abs","smull2","","sqdmull2","","","","","",},
    {"saddl2","rev64","saddw2","","ssubl2","saddlp","ssubw2","suqadd","addhn2","cls","sabal2","","subhn2","sadalp","sabdl2","sqabs","smlal2","cmgt","sqdmlal2","cmeq","smlsl2","cmlt","sqdmlsl2","abs","smull2","fcmgt","sqdmull2","fcmeq","","fcmlt","","fabs",},
    {"","","","","","","","suqadd","","","","","","","","sqabs","","cmgt","","cmeq","","cmlt","","abs","","fcmgt","","fcmeq","pmull2","fcmlt","","fabs",},
  },
  {
    {"uaddl2","rev32","uaddw2","","usubl2","uaddlp","usubw2","usqadd","raddhn2","clz","uabal2","mvn","rsubhn2","uadalp","uabdl2","sqneg","umlal2","cmge","","cmle","umlsl2","","","neg","umull2","","","","","","","",},
    {"uaddl2","rev32","uaddw2","","usubl2","uaddlp","usubw2","usqadd","raddhn2","clz","uabal2","rbit","rsubhn2","uadalp","uabdl2","sqneg","umlal2","cmge","","cmle","umlsl2","","","neg","umull2","","","","","","","",},
    {"uaddl2","","uaddw2","","usubl2","uaddlp","usubw2","usqadd","raddhn2","clz","uabal2","","rsubhn2","uadalp","uabdl2","sqneg","umlal2","cmge","","cmle","umlsl2","","","neg","umull2","fcmge","","fcmle","","","","fneg",},
    {"","","","","","","","usqadd","","","","","","","","sqneg","","cmge","","cmle","","","","neg","","fcmge","","fcmle","","","","fneg",},
  },
};

// shift-imm: kVecShiftName[U][opc5][size] -> mnemonic
static const char* const kVecShiftName[2][32][4] = {
  {
    {"sshr","sshr","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"ssra","ssra","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
  },
  {
    {"ushr","ushr","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"usra","usra","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
    {"","","","",},
  },
};

// permute/copy: kVecPermName[U][size][op6(6b)] -> mnemonic
static const char* const kVecPermName[2][4][64] = {
  {
    {"tbl","dup","","dup","tbx","","uzp1","mov","tbl","","trn1","smov","tbx","","zip1","umov","tbl","","","","tbx","","uzp2","","tbl","","trn2","","tbx","","zip2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
    {"","fmaxnm","","fmla","","fadd","uzp1","fmulx","","fcmeq","trn1","","","fmax","zip1","frecps","","","","","","","uzp2","","","","trn2","","","","zip2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
    {"","","","","","","uzp1","","","","trn1","","","","zip1","","","","","","","","uzp2","","","","trn2","","","","zip2","","","","","","","sdot","","usdot","","smmla","","usmmla","","","","","","","","","","","","","","","","","","","","",},
    {"","fminnm","","fmls","","fsub","uzp1","","","","trn1","","","fmin","zip1","frsqrts","","","","","","","uzp2","","","","trn2","","","","zip2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
  },
  {
    {"ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","ext","mov","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
    {"","fmaxnmp","","","","faddp","","fmul","","fcmge","","facge","","fmaxp","","fdiv","","","","","","","","","","","","","","","","","","sqrdmlah","","sqrdmlsh","","","","","","","","","","","","","","fcmla","","fcmla","","fcmla","","fcmla","","fcadd","","bfmmla","","fcadd","","bfdot",},
    {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","sqrdmlah","","sqrdmlsh","","udot","","","","ummla","","","","","","","","fcmla","","fcmla","","fcmla","","fcmla","","fcadd","","","","fcadd","","",},
    {"","fminnmp","","","","fabd","","","","fcmgt","","facgt","","fminp","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","fcmla","","fcmla","","fcmla","","fcmla","","fcadd","","","","fcadd","","bfmlalt",},
  },
};

// kVecMiscTab[U][size][opc5][b20_16] -> mnemonic (""=unallocated)
static const char* const kVecMiscTab[2][4][32][32] = {
 {
  {
   {"saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2",},
   {"rev64","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2",},
   {"rev16","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2",},
   {"saddlp","xtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2",},
   {"suqadd","","","","","","","","","","","","","","","","saddlv","","","","","","","","","","","","","","","",},
   {"addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2",},
   {"cls","sqxtn2","","","","","","","aese","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2",},
   {"cnt","","","","","","","","aesd","","","","","","","","","","","","","","","","","","","","","","","",},
   {"subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2",},
   {"sadalp","fcvtn2","","","","","","","aesmc","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2",},
   {"sqabs","fcvtl2","","","","","","","aesimc","","","","","","","","","","","","","","","","","","","","","","","",},
   {"smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2",},
   {"cmgt","frintn","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmeq","frintm","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2",},
   {"cmlt","fcvtns","","","","","","","","","","","","","","","smaxv","sminv","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"abs","fcvtms","","","","","","","","","","","","","","","","addv","","","","","","","","","","","","","","",},
   {"smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2",},
   {"","fcvtas","","","","","","","","","","","","","","","fmaxnmv","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","scvtf","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2",},
   {"","frint32z","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint64z","","","","","","","","","","","","","","","fmaxv","","","","","","","","","","","","","","","",},
  },
  {
   {"saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2",},
   {"rev64","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2",},
   {"saddlp","xtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2",},
   {"suqadd","","","","","","","","","","","","","","","","saddlv","","","","","","","","","","","","","","","",},
   {"addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2",},
   {"cls","sqxtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2",},
   {"sadalp","fcvtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2",},
   {"sqabs","fcvtl2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2",},
   {"cmgt","frintn","","","","","","","","","","","","","","","","","","","","","","","","frintn","","","","","","",},
   {"sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2",},
   {"cmeq","frintm","","","","","","","","","","","","","","","","","","","","","","","","frintm","","","","","","",},
   {"smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2",},
   {"cmlt","fcvtns","","","","","","","","","","","","","","","smaxv","sminv","","","","","","","","fcvtns","","","","","","",},
   {"sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2",},
   {"abs","fcvtms","","","","","","","","","","","","","","","","addv","","","","","","","","fcvtms","","","","","","",},
   {"smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2",},
   {"","fcvtas","","","","","","","","","","","","","","","","","","","","","","","","fcvtas","","","","","","",},
   {"sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2",},
   {"","scvtf","","","","","","","","","","","","","","","","","","","","","","","","scvtf","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint32z","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint64z","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
  },
  {
   {"saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2","saddl2",},
   {"rev64","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2","saddw2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2","ssubl2",},
   {"saddlp","xtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2","ssubw2",},
   {"suqadd","","","","","","","","","","","","","","","","saddlv","","","","","","","","","","","","","","","",},
   {"addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2","addhn2",},
   {"cls","sqxtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2","sabal2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2","subhn2",},
   {"sadalp","bfcvtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2","sabdl2",},
   {"sqabs","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2","smlal2",},
   {"cmgt","frintp","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2","sqdmlal2",},
   {"cmeq","frintz","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2","smlsl2",},
   {"cmlt","fcvtps","","","","","","","","","","","","","","","smaxv","sminv","","","","","","","","","","","","","","",},
   {"sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2","sqdmlsl2",},
   {"abs","fcvtzs","","","","","","","","","","","","","","","","addv","","","","","","","","","","","","","","",},
   {"smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2","smull2",},
   {"fcmgt","urecpe","","","","","","","","","","","","","","","fminnmv","","","","","","","","","","","","","","","",},
   {"sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2","sqdmull2",},
   {"fcmeq","frecpe","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmlt","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fabs","","","","","","","","","","","","","","","","fminv","","","","","","","","","","","","","","","",},
  },
  {
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"suqadd","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sqabs","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmgt","frintp","","","","","","","","","","","","","","","","","","","","","","","","frintp","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmeq","frintz","","","","","","","","","","","","","","","","","","","","","","","","frintz","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmlt","fcvtps","","","","","","","","","","","","","","","","","","","","","","","","fcvtps","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"abs","fcvtzs","","","","","","","","","","","","","","","","","","","","","","","","fcvtzs","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmgt","","","","","","","","","","","","","","","","","","","","","","","","fcmgt","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmeq","frecpe","","","","","","","","","","","","","","","","","","","","","","","fcmeq","frecpe","","","","","","",},
   {"pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2","pmull2",},
   {"fcmlt","","","","","","","","","","","","","","","","","","","","","","","","fcmlt","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fabs","","","","","","","","","","","","","","","","","","","","","","","","fabs","","","","","","","",},
  },
 },
 {
  {
   {"uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2",},
   {"rev32","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2",},
   {"uaddlp","sqxtun2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2",},
   {"usqadd","shll2","","","","","","","","","","","","","","","uaddlv","","","","","","","","","","","","","","","",},
   {"raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2",},
   {"clz","uqxtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2",},
   {"mvn","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2",},
   {"uadalp","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2",},
   {"sqneg","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2",},
   {"cmge","frinta","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmle","frintx","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2",},
   {"","fcvtnu","","","","","","","","","","","","","","","umaxv","uminv","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"neg","fcvtmu","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2",},
   {"","fcvtau","","","","","","","","","","","","","","","fmaxnmv","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","ucvtf","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint32x","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint64x","","","","","","","","","","","","","","","fmaxv","","","","","","","","","","","","","","","",},
  },
  {
   {"uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2",},
   {"rev32","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2",},
   {"uaddlp","sqxtun2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2",},
   {"usqadd","shll2","","","","","","","","","","","","","","","uaddlv","","","","","","","","","","","","","","","",},
   {"raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2",},
   {"clz","uqxtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2",},
   {"rbit","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2",},
   {"uadalp","fcvtxn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2",},
   {"sqneg","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2",},
   {"cmge","frinta","","","","","","","","","","","","","","","","","","","","","","","","frinta","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmle","frintx","","","","","","","","","","","","","","","","","","","","","","","","frintx","","","","","","",},
   {"umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2",},
   {"","fcvtnu","","","","","","","","","","","","","","","umaxv","uminv","","","","","","","","fcvtnu","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"neg","fcvtmu","","","","","","","","","","","","","","","","","","","","","","","","fcvtmu","","","","","","",},
   {"umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2",},
   {"","fcvtau","","","","","","","","","","","","","","","","","","","","","","","","fcvtau","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","ucvtf","","","","","","","","","","","","","","","","","","","","","","","","ucvtf","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint32x","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","frint64x","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
  },
  {
   {"uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2","uaddl2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2","uaddw2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2","usubl2",},
   {"uaddlp","sqxtun2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2","usubw2",},
   {"usqadd","shll2","","","","","","","","","","","","","","","uaddlv","","","","","","","","","","","","","","","",},
   {"raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2","raddhn2",},
   {"clz","uqxtn2","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2","uabal2",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2","rsubhn2",},
   {"uadalp","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2","uabdl2",},
   {"sqneg","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2","umlal2",},
   {"cmge","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmle","frinti","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2","umlsl2",},
   {"","fcvtpu","","","","","","","","","","","","","","","umaxv","uminv","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"neg","fcvtzu","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2","umull2",},
   {"fcmge","ursqrte","","","","","","","","","","","","","","","fminnmv","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmle","frsqrte","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fneg","fsqrt","","","","","","","","","","","","","","","fminv","","","","","","","","","","","","","","","",},
  },
  {
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"usqadd","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"sqneg","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmge","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"cmle","frinti","","","","","","","","","","","","","","","","","","","","","","","","frinti","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","fcvtpu","","","","","","","","","","","","","","","","","","","","","","","","fcvtpu","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"neg","fcvtzu","","","","","","","","","","","","","","","","","","","","","","","","fcvtzu","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmge","","","","","","","","","","","","","","","","","","","","","","","","fcmge","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fcmle","frsqrte","","","","","","","","","","","","","","","","","","","","","","","fcmle","frsqrte","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","","",},
   {"fneg","fsqrt","","","","","","","","","","","","","","","","","","","","","","","fneg","fsqrt","","","","","","",},
  },
 },
};

// kVecMiscLong[U][size][opc5] -> mnemonic when b20:16 is a register
// (name identical for all 32 values of the field); "" otherwise.
static const char* const kVecMiscLong[2][4][32] = {
 {
  {"saddl2","rev64","saddw2","rev16","ssubl2","","ssubw2","","addhn2","","sabal2","","subhn2","","sabdl2","","smlal2","","","","smlsl2","","","","smull2","","","scvtf","pmull2","frint32z","","",},
  {"saddl2","rev64","saddw2","","ssubl2","","ssubw2","","addhn2","","sabal2","","subhn2","","sabdl2","","smlal2","","sqdmlal2","","smlsl2","","sqdmlsl2","","smull2","fcvtas","sqdmull2","scvtf","","frint32z","","frint64z",},
  {"saddl2","rev64","saddw2","","ssubl2","","ssubw2","","addhn2","","sabal2","","subhn2","","sabdl2","sqabs","smlal2","","sqdmlal2","","smlsl2","","sqdmlsl2","","smull2","","sqdmull2","","","fcmlt","","",},
  {"","","","","","","","suqadd","","","","","","","","sqabs","","","","","","","","","","fcmgt","","","pmull2","fcmlt","","fabs",},
 },
 {
  {"uaddl2","rev32","uaddw2","","usubl2","","usubw2","","raddhn2","","uabal2","mvn","rsubhn2","uadalp","uabdl2","sqneg","umlal2","","","","umlsl2","","","","umull2","","","ucvtf","","frint32x","","",},
  {"uaddl2","rev32","uaddw2","","usubl2","","usubw2","","raddhn2","","uabal2","rbit","rsubhn2","","uabdl2","sqneg","umlal2","","","","umlsl2","","","","umull2","fcvtau","","ucvtf","","frint32x","","frint64x",},
  {"uaddl2","","uaddw2","","usubl2","","usubw2","","raddhn2","","uabal2","","rsubhn2","uadalp","uabdl2","sqneg","umlal2","cmge","","","umlsl2","","","","umull2","","","","","","","",},
  {"","","","","","","","usqadd","","","","","","","","sqneg","","cmge","","","","fcvtpu","","","","fcmge","","","","","","",},
 },
};

// shift-imm (01111, bit10=1, immh:immb = bits[22:16] != 0):
// kVecShiftImmName[U][opc5][esize 0=b,1=h,2=s,3=d] -> mnemonic
// ("" = unallocated for that element size). The esize is the element size
// being shifted (destination size for narrow ops, source size for long
// ops). Q=1 appends "2" for narrow (opc 16..19) and long (opc 20) groups.
static const char* const kVecShiftImmName[2][32][4] = {
  { /* U=0, opc5 = bits[15:11] */
    {"sshr","sshr","sshr","sshr"},   // 0
    {"","","",""},                  // 1
    {"ssra","ssra","ssra","ssra"},  // 2
    {"","","",""},                  // 3
    {"srshr","srshr","srshr","srshr"}, // 4
    {"","","",""},                  // 5
    {"srsra","srsra","srsra","srsra"}, // 6
    {"","","",""},                  // 7
    {"","","",""},                  // 8
    {"","","",""},                  // 9
    {"shl","shl","shl","shl"},       // 10
    {"","","",""},                  // 11
    {"","","",""},                  // 12
    {"","","",""},                  // 13
    {"sqshl","sqshl","sqshl","sqshl"}, // 14
    {"","","",""},                  // 15
    {"shrn","shrn","shrn",""},      // 16
    {"rshrn","rshrn","rshrn",""},   // 17
    {"sqshrn","sqshrn","sqshrn",""},// 18
    {"sqrshrn","sqrshrn","sqrshrn",""}, // 19
    {"sshll","sshll","sshll",""},    // 20
    {"","","",""},                  // 21
    {"","","",""},                  // 22
    {"","","",""},                  // 23
    {"","","",""},                  // 24
    {"","","",""},                  // 25
    {"","","",""},                  // 26
    {"","","",""},                  // 27
    {"","scvtf","scvtf","scvtf"},    // 28
    {"","","",""},                  // 29
    {"","","",""},                  // 30
    {"","fcvtzs","fcvtzs","fcvtzs"}, // 31
  },
  { /* U=1 */
    {"ushr","ushr","ushr","ushr"},   // 0
    {"","","",""},                  // 1
    {"usra","usra","usra","usra"},  // 2
    {"","","",""},                  // 3
    {"urshr","urshr","urshr","urshr"}, // 4
    {"","","",""},                  // 5
    {"ursra","ursra","ursra","ursra"}, // 6
    {"","","",""},                  // 7
    {"sri","sri","sri","sri"},       // 8
    {"","","",""},                  // 9
    {"sli","sli","sli","sli"},       // 10
    {"","","",""},                  // 11
    {"sqshlu","sqshlu","sqshlu","sqshlu"}, // 12
    {"","","",""},                  // 13
    {"uqshl","uqshl","uqshl","uqshl"}, // 14
    {"","","",""},                  // 15
    {"sqshrun","sqshrun","sqshrun",""}, // 16
    {"sqrshrun","sqrshrun","sqrshrun",""}, // 17
    {"uqshrn","uqshrn","uqshrn",""}, // 18
    {"uqrshrn","uqrshrn","uqrshrn",""}, // 19
    {"ushll","ushll","ushll",""},    // 20
    {"","","",""},                  // 21
    {"","","",""},                  // 22
    {"","","",""},                  // 23
    {"","","",""},                  // 24
    {"","","",""},                  // 25
    {"","","",""},                  // 26
    {"","","",""},                  // 27
    {"","ucvtf","ucvtf","ucvtf"},    // 28
    {"","","",""},                  // 29
    {"","","",""},                  // 30
    {"","fcvtzu","fcvtzu","fcvtzu"}, // 31
  },
};

// indexed element (01111, bit10=0):
// kVecIdxName[U][opc5][size] -> mnemonic ("" = unallocated).
// size = bits[23:22]: 0/1 select .h forms (FP vs integer/widen source),
// 2 = .s, 3 = .d. Q appends "2" for the integer widening group.
static const char* const kVecIdxName[2][32][4] = {
  {
    {"","","fmlal",""},
    {"","","fmlal",""},
    {"fmla","","fmla","fmla"},
    {"fmla","","fmla","fmla"},
    {"","smlal","smlal",""},
    {"","smlal","smlal",""},
    {"","sqdmlal","sqdmlal",""},
    {"","sqdmlal","sqdmlal",""},
    {"","","fmlsl",""},
    {"","","fmlsl",""},
    {"fmls","","fmls","fmls"},
    {"fmls","","fmls","fmls"},
    {"","smlsl","smlsl",""},
    {"","smlsl","smlsl",""},
    {"","sqdmlsl","sqdmlsl",""},
    {"","sqdmlsl","sqdmlsl",""},
    {"","mul","mul",""},
    {"","mul","mul",""},
    {"fmul","","fmul","fmul"},
    {"fmul","","fmul","fmul"},
    {"","smull","smull",""},
    {"","smull","smull",""},
    {"","sqdmull","sqdmull",""},
    {"","sqdmull","sqdmull",""},
    {"","sqdmulh","sqdmulh",""},
    {"","sqdmulh","sqdmulh",""},
    {"","sqrdmulh","sqrdmulh",""},
    {"","sqrdmulh","sqrdmulh",""},
    {"","","sdot",""},
    {"","","sdot",""},
    {"sudot","bfdot","usdot","bfmlalt"},
    {"sudot","bfdot","usdot","bfmlalt"},
  },
  {
    {"","mla","mla",""},
    {"","mla","mla",""},
    {"","fcmla","fcmla",""},
    {"","fcmla","fcmla",""},
    {"","umlal","umlal",""},
    {"","umlal","umlal",""},
    {"","fcmla","fcmla",""},
    {"","fcmla","fcmla",""},
    {"","mls","mls",""},
    {"","mls","mls",""},
    {"","fcmla","fcmla",""},
    {"","fcmla","fcmla",""},
    {"","umlsl","umlsl",""},
    {"","umlsl","umlsl",""},
    {"","fcmla","fcmla",""},
    {"","fcmla","fcmla",""},
    {"","","fmlal2",""},
    {"","","fmlal2",""},
    {"fmulx","","fmulx","fmulx"},
    {"fmulx","","fmulx","fmulx"},
    {"","umull","umull",""},
    {"","umull","umull",""},
    {"","","",""},
    {"","","",""},
    {"","","fmlsl2",""},
    {"","","fmlsl2",""},
    {"","sqrdmlah","sqrdmlah",""},
    {"","sqrdmlah","sqrdmlah",""},
    {"","","udot",""},
    {"","","udot",""},
    {"","sqrdmlsh","sqrdmlsh",""},
    {"","sqrdmlsh","sqrdmlsh",""},
  },
};

// ---- '01110' shared helpers ------------------------------------------------
// The AdvSIMD copy ops (dup/ins/mov/umov/smov) pack the element size and
// lane index into imm5 = bits[20:16]: element size is 8 << ctz(imm5)
// (b/h/s/d) and the index is imm5 >> (eszCode + 1). imm5 == 0 or with all
// low-4 bits clear (.q / .x forms) is unallocated.
inline bool vecImm5Elem(uint32_t imm5, uint32_t& eszCode, uint32_t& index) {
    if (imm5 == 0 || (imm5 & 0xf) == 0) return false;
    uint32_t tz = 0;
    while (!((imm5 >> tz) & 1)) ++tz;      // ctz, 0..3 here
    eszCode = tz;
    index = imm5 >> (tz + 1);
    return true;
}

// Element letter for an esize code (0=b 1=h 2=s 3=d).
inline char vecElemChar(uint32_t eszCode) {
    return "bhsd"[eszCode & 3];
}

// True for floating-point mnemonics in the SIMD tables.
inline bool vecNameIsFp(const char* mn) {
    return mn && mn[0] == 'f';
}

// FP arrangement for the '01110' ThreeSame/Misc groups: the size field's
// low bit selects double (sz odd -> .2d, Q must be 1) vs single
// (sz even -> .2s/.4s). Returns "" when the Q==0 .1d form is invalid.
inline const char* vecFpArr(bool Q, uint32_t sz) {
    if (sz & 1) return Q ? "2d" : "";
    return Q ? "4s" : "2s";
}

}  // namespace arm64
}  // namespace dc
