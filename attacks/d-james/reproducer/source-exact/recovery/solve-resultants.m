load "D1-checkpoint.m";
D1old:=D1;
load "D2-checkpoint.m";
D2old:=D2;
load "D3-checkpoint.m";
D3old:=D3;
D1:=P!D1old; D2:=P!D2old; D3:=P!D3old;
F:=BaseRing(P);
load "pencil-data.m";

t0:=Realtime();
R12:=Resultant(D1,D2,1);
print "R12_DONE","realtime",Realtime(t0),"degree_v",Degree(R12,2),"terms",#Terms(R12),
      "memory",GetMemoryUsage();
t1:=Realtime();
R13:=Resultant(D1,D3,1);
print "R13_DONE","realtime",Realtime(t1),"degree_v",Degree(R13,2),"terms",#Terms(R13),
      "memory",GetMemoryUsage();
Q<t>:=PolynomialRing(F);
function ToUni(r)
 return &+[F!MonomialCoefficient(r,v^i)*t^i:i in [0..Degree(r,2)]];
end function;
r12:=ToUni(R12); r13:=ToUni(R13);
t2:=Realtime(); common:=GCD(r12,r13);
print "RESULTANT_GCD_DONE","realtime",Realtime(t2),"degree",Degree(common),
      "memory",GetMemoryUsage();
SetOutputFile("common-resultant.m":Overwrite:=true);
print "F:=GF(5); Q<t>:=PolynomialRing(F);";
print "CommonResultant :=",common,";";
UnsetOutputFile();
cf:=Factorization(common);
print "COMMON_FACTOR_DEGREES",[<Degree(z[1]),z[2]>:z in cf];
inds:=[z[1]:z in cf|Degree(z[1]) eq 94];
print "DEG94COUNT",#inds;

load "../public-data.m";
assert source_commit eq "4328ab366c066554094033297eb1ef3ec8b21c6f";
assert source_profile eq "d-james-128-q5";
assert FixedTarget eq [0:i in [1..code_length]];
valid:=0;
for h in inds do
 K<vv>:=ext<F|h>;
 KU<uu>:=PolynomialRing(K);
 function SubV(poly)
  out:=KU!0;
  for mon in Monomials(poly) do
   ex:=Exponents(mon);
   out+:=K!MonomialCoefficient(poly,mon)*uu^ex[1]*vv^ex[2];
  end for;
  return out;
 end function;
 t3:=Realtime();
 gu:=GCD(GCD(SubV(D1),SubV(D2)),SubV(D3));
 print "U_GCD_DONE","realtime",Realtime(t3),"degree",Degree(gu);
 for rootpair in Roots(gu) do
  uv:=rootpair[1];
  AK:=ChangeRing(A0,K)+uv*ChangeRing(A1,K)+vv*ChangeRing(A2,K);
  kr:=Kernel(Transpose(AK));
  if Rank(AK) eq 93 and Dimension(kr) eq 1 then
   gamma:=Eltseq(Basis(kr)[1]);
   gamma_coords:=Matrix(F,94,94,
       &cat[[F!z:z in Eltseq(gamma[i])]:i in [1..94]]);
   if Rank(gamma_coords) eq 94 then
    unexpanded:=Matrix(K,public_dimension,code_length,
      &cat[[&+[gamma[i]*K!(F!PublicFlat[s][(i-1)*code_length+j]):i in [1..94]]
             :j in [1..code_length]]:s in [1..public_dimension]]);
    parent:=RowSpace(unexpanded);
    pb:=Basis(parent);
    parentq:=RowSpace(Matrix(K,#pb,code_length,
      &cat[[z^q:z in Eltseq(w)]:w in pb]));
    inter:=parent meet parentq;
    if Rank(unexpanded) eq 2 and Dimension(inter) eq 1 then
     trace_t:=Eltseq(Basis(inter)[1]);
     trace_coords:=Matrix(F,code_length,94,
       &cat[[F!z:z in Eltseq(trace_t[j])]:j in [1..code_length]]);
     if Rank(trace_coords) eq code_length then
      valid+:=1;
      if valid eq 1 then
       SetOutputFile("recovered-basis.m":Overwrite:=true);
       print "RecoveredSchema := \"djames-q5-128-public-basis-v1\";";
       print "RecoveredModulusCoefficients :=",[Integers()!z:z in Eltseq(h)],";";
       print "RecoveredVCoords :=",[Integers()!z:z in Eltseq(vv)],";";
       print "RecoveredUCoords :=",[Integers()!z:z in Eltseq(uv)],";";
       print "RecoveredGammaCoords :=",
         [[Integers()!z:z in Eltseq(gamma[i])]:i in [1..94]],";";
       print "RecoveredTraceTCoords :=",
         [[Integers()!z:z in Eltseq(trace_t[j])]:j in [1..code_length]],";";
       UnsetOutputFile();
      end if;
      print "VALID_RECOVERY",valid,"pencil_rank",Rank(AK),
        "gamma_rank",Rank(gamma_coords),"parent_rank",Rank(unexpanded),
        "intersection_dim",Dimension(inter),"trace_t_rank",Rank(trace_coords);
     end if;
    end if;
   end if;
  end if;
 end for;
end for;
print "VALID_RECOVERY_COUNT",valid,"memory",GetMemoryUsage();
assert valid eq 1;
quit;

