load "pencil-data.m";
assert Nrows(A0) eq 111 and Ncols(A0) eq 94;
assert Nrows(A1) eq 111 and Ncols(A1) eq 94;
assert Nrows(A2) eq 111 and Ncols(A2) eq 94;
n:=94; deg:=n; rows:=[1..93] cat [95]; cols:=[1..n];
E<a>:=ext<F|3>;
pts:=[x:x in E][1..deg+1];
V:=Matrix(E,deg+1,deg+1,[pts[i]^(j-1):i,j in [1..deg+1]]);
Vi:=V^-1;
B0:=ChangeRing(Submatrix(A0,rows,cols),E);
B1:=ChangeRing(Submatrix(A1,rows,cols),E);
B2:=ChangeRing(Submatrix(A2,rows,cols),E);
t0:=Realtime(); c0:=Cputime();
CV:=ZeroMatrix(E,deg+1,deg+1);
for j in [1..deg+1] do
 vals:=Matrix(E,deg+1,1,
   [Determinant(B0+pts[i]*B1+pts[j]*B2):i in [1..deg+1]]);
 co:=Vi*vals;
 for i in [1..deg+1] do CV[i,j]:=co[i,1]; end for;
 if j mod 10 eq 0 then print "D3_INTERP_ROW",j,"realtime",Realtime(t0); end if;
end for;
C:=ZeroMatrix(E,deg+1,deg+1);
for i in [1..deg+1] do
 co:=Vi*Matrix(E,deg+1,1,[CV[i,j]:j in [1..deg+1]]);
 for j in [1..deg+1] do C[i,j]:=co[j,1]; end for;
end for;
assert &and[x^5 eq x:x in Eltseq(C)];
assert &and[C[i,j] eq 0:i,j in [1..deg+1]|i+j-2 gt deg];
P<u,v>:=PolynomialRing(F,2);
D3:=&+[F!C[i,j]*u^(i-1)*v^(j-1):i,j in [1..deg+1]];
print "D3_INTERP_DONE","realtime",Realtime(t0),"cpu",Cputime(c0),
      "terms",#Terms(D3),"bidegree",Degree(D3,1),Degree(D3,2),
      "memory",GetMemoryUsage();
SetOutputFile("D3-checkpoint.m":Overwrite:=true);
print "P<u,v> := PolynomialRing(GF(5),2);";
print "D3 :=",D3,";";
UnsetOutputFile();
quit;

